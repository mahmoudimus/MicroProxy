package org.microproxy;

import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Makes the proxy a relay for reverse tunnels ({@link HttpProxyServerBootstrap#withRelay}): agents
 * next to backends that accept no inbound connections dial out to the relay, and the relay sends
 * its users' requests back down those connections. An agent opens TLS to the relay and asks to
 * upgrade:
 *
 * <pre>
 * GET /.well-known/microproxy-tunnel HTTP/1.1
 * Host: relay.example.com
 * Connection: Upgrade
 * Upgrade: microproxy-tunnel/1
 * Authorization: Bearer &lt;token&gt;
 * MicroProxy-Backend: notebooks
 * </pre>
 *
 * <p>The relay asks its {@link Builder#authenticator authenticator}, answers {@code 101 Switching
 * Protocols}, and from then on is the HTTP/2 client on that connection: it opens a stream for each
 * user request routed to the backend. A user request for a backend without a connected agent is
 * answered {@code 503} ({@link ProxyFailure.NoTunnelAgent}, response flag {@code UH}). Which
 * backend a user request goes to is decided by the {@linkplain Builder#route routes}, in order:
 * by its host, its path prefix or a header, which a filter or script may set; then by the
 * {@linkplain Builder#defaultBackend default backend}.
 *
 * <p>The relay serves its users as a {@linkplain HttpProxyServerBootstrap#withReverseProxy reverse
 * proxy} does, on its listeners as configured (HTTP/1, HTTP/2, HTTP/3 next to a TLS listener):
 * requests go to the agent in origin-form with the user's {@code Host} (the backend's name when the
 * request has none); a {@code CONNECT} goes down a tunnel of the backend its host routes to, as a
 * {@code CONNECT <backend>:<port>} stream that the agent serves only for a port it allows ({@link
 * AgentOptions.Builder#tcpPorts}), and the user gets the agent's answer ({@code 403} for a port it
 * does not allow); neither MITM nor CONNECT-UDP is served, even when set. Each request takes a
 * stream on the backend's agent with the fewest streams. While every agent is at its
 * SETTINGS_MAX_CONCURRENT_STREAMS, the request waits up to the {@linkplain
 * HttpProxyServerBootstrap#withConnectTimeout connect timeout} (at least a second) for a stream,
 * then is answered {@code 503} ({@link ProxyFailure.NoConnectionAvailable}, flag {@code UO}). A
 * stream the agent left unprocessed ({@code REFUSED_STREAM}, or above a {@code GOAWAY}'s last
 * stream id) is sent again once, on another agent when there is one, with its body: the relay keeps
 * up to 64 KiB of a body for that, and answers {@code 502} when more had been sent, or when an
 * HTTP/2 or HTTP/3 user is still sending it. A request in flight on a
 * tunnel that drops is answered {@code 502}. Agents connect on a {@linkplain Builder#tunnelPort
 * tunnel port} of their own, on the proxy's user listener at the tunnel path ({@link
 * Builder#sameListener}), or both: a relay with neither does not start.
 *
 * <pre>{@code
 * MicroProxy.bootstrap()
 *         .withSslContextSource(new KeyStoreSslContextSource(Path.of("relay.p12"), password))
 *         .withRelay(RelayOptions.builder()
 *                 .authenticator(TunnelTokens.fromFile(Path.of("tunnel-tokens")))
 *                 .defaultBackend("notebooks")
 *                 .build())
 *         .start();
 * }</pre>
 *
 * <p>Agents authenticate with a bearer token ({@link TunnelTokens}), a TLS client certificate on
 * the tunnel port ({@link Builder#agentTrust}, {@link CertificateTunnelAuthenticator}), either
 * ({@link TunnelAuthenticator#anyOf}), or whatever an embedder's authenticator checks. Users can be
 * authenticated per backend after routing with {@link Builder#userAuthenticator} and {@link
 * Builder#backend} ({@link Access#PUBLIC}, {@link Access#AUTHENTICATED}, {@link
 * Access#users(Collection)}), answering {@code 401} with {@code WWW-Authenticate} when
 * unauthenticated and {@code 403} when the user is not allowed for that backend; {@link
 * HttpProxyServerBootstrap#withProxyAuthenticator} instead applies globally to every backend before
 * routing and cannot be combined with per-backend access rules.
 *
 * <p>Starting fails when the relay has no TLS for its agents (neither {@link Builder#tls} nor the
 * listener's {@link HttpProxyServerBootstrap#withSslContextSource}) unless {@link
 * Builder#allowPlaintextForTests} is set, when the {@link #keepaliveInterval()} is not below the
 * {@linkplain HttpProxyServerBootstrap#withIdleConnectionTimeout idle timeout}, without the
 * {@code http2-codec} module, and with SOCKS, transparent mode or a {@linkplain
 * HttpProxyServerBootstrap#withReverseProxy reverse proxy} upstream, which a relay has no use for.
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class RelayOptions {

    /** The path agents ask to upgrade at, unless {@link Builder#tunnelPath} names another. */
    public static final String DEFAULT_TUNNEL_PATH = "/.well-known/microproxy-tunnel";

    /**
     * One or more {@code /segment}s of RFC 3986 path characters ({@code pchar}), whose
     * percent-encodings are well formed and in upper case.
     */
    private static final Pattern PATH = Pattern.compile("(?:/(?:[A-Za-z0-9\\-._~!$&'()*+,;=:@]|%[0-9A-F]{2})++)++");

    private final int tunnelPort;
    private final boolean sameListener;
    private final InvertingProxyOptions invertingProxy;
    private final String tunnelPath;
    private final SslContextSource tls;
    private final TunnelAuthenticator authenticator;
    private final boolean allowPlaintextForTests;
    private final Duration keepaliveInterval;
    private final Duration pingAckTimeout;
    private final int maxUpgradeAttemptsPerAddress;
    private final int maxTunnelsPerBackend;
    private final int maxTunnelsPerAgent;
    private final String defaultBackend;
    private final List<X509Certificate> agentTrust;
    private final List<Route> routes;
    private final Set<String> backends;
    private final ProxyAuthenticator userAuthenticator;
    private final Map<String, Access> backendAccess;
    private final Map<String, List<HashPolicy>> backendHashPolicies;
    private final Map<String, Integer> backendMaxTunnels;
    private final Set<String> knownBackends;

    private RelayOptions(Builder b) {
        tunnelPort = b.tunnelPort;
        sameListener = b.sameListener;
        invertingProxy = b.invertingProxy;
        tunnelPath = b.tunnelPath;
        tls = b.tls;
        authenticator = b.authenticator;
        allowPlaintextForTests = b.allowPlaintextForTests;
        keepaliveInterval = b.keepaliveInterval;
        pingAckTimeout = b.pingAckTimeout;
        maxUpgradeAttemptsPerAddress = b.maxUpgradeAttemptsPerAddress;
        maxTunnelsPerBackend = b.maxTunnelsPerBackend;
        maxTunnelsPerAgent = b.maxTunnelsPerAgent;
        defaultBackend = b.defaultBackend;
        agentTrust = b.agentTrust;
        routes = List.copyOf(b.routes);
        backends = b.backends;
        userAuthenticator = b.userAuthenticator;
        backendAccess = Collections.unmodifiableMap(new LinkedHashMap<>(b.backendAccess));
        backendHashPolicies = Collections.unmodifiableMap(new LinkedHashMap<>(b.backendHashPolicies));
        backendMaxTunnels = Collections.unmodifiableMap(new LinkedHashMap<>(b.backendMaxTunnels));
        Set<String> known = new LinkedHashSet<>(backends);
        known.addAll(backendAccess.keySet());
        known.addAll(backendHashPolicies.keySet());
        known.addAll(backendMaxTunnels.keySet());
        for (Route route : routes) {
            switch (route) {
                case Route.Host r -> known.add(r.backend());
                case Route.PathPrefix r -> known.add(r.backend());
                case Route.HostSuffix r -> { }
                case Route.Header r -> { }
                case Route.Flow r -> { }
            }
        }
        if (defaultBackend != null) known.add(defaultBackend);
        if (invertingProxy != null) known.addAll(invertingProxy.backends());
        known.addAll(AnyTunnelAuthenticator.tokenBackends(authenticator));
        knownBackends = Collections.unmodifiableSet(known);
    }

    /**
     * Starts a builder with the default settings. {@link Builder#authenticator} has no default.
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
        b.tunnelPort = tunnelPort;
        b.sameListener = sameListener;
        b.invertingProxy = invertingProxy;
        b.tunnelPath = tunnelPath;
        b.tls = tls;
        b.authenticator = authenticator;
        b.allowPlaintextForTests = allowPlaintextForTests;
        b.keepaliveInterval = keepaliveInterval;
        b.pingAckTimeout = pingAckTimeout;
        b.maxUpgradeAttemptsPerAddress = maxUpgradeAttemptsPerAddress;
        b.maxTunnelsPerBackend = maxTunnelsPerBackend;
        b.maxTunnelsPerAgent = maxTunnelsPerAgent;
        b.defaultBackend = defaultBackend;
        b.agentTrust = agentTrust;
        b.routes = new ArrayList<>(routes);
        b.backends = backends;
        b.userAuthenticator = userAuthenticator;
        b.backendAccess = new LinkedHashMap<>(backendAccess);
        b.backendHashPolicies = new LinkedHashMap<>(backendHashPolicies);
        b.backendMaxTunnels = new LinkedHashMap<>(backendMaxTunnels);
        return b;
    }

    /**
     * The port agents connect to, or -1 (the default) for none: agents then connect only on the
     * proxy's own listener, which takes them with {@link #sameListener()}. 0 is any free port.
     *
     * @return the tunnel port, 0 for any free one, or -1 for none
     */
    public int tunnelPort() {
        return tunnelPort;
    }

    /**
     * Whether agents may also upgrade on the proxy's user listener, at the {@linkplain
     * #tunnelPath() tunnel path} (off by default). See {@link Builder#sameListener}.
     *
     * @return whether the user listener takes agents
     */
    public boolean sameListener() {
        return sameListener;
    }

    /**
     * What google/inverting-proxy agents may serve ({@link Builder#invertingProxy}).
     *
     * @return the options, or null if the relay takes none
     */
    public InvertingProxyOptions invertingProxy() {
        return invertingProxy;
    }

    /** {@return the path agents ask to upgrade at ({@link #DEFAULT_TUNNEL_PATH} by default)} */
    public String tunnelPath() {
        return tunnelPath;
    }

    /**
     * The TLS of the separate {@linkplain #tunnelPort() tunnel port}, or null for the listener's
     * ({@link HttpProxyServerBootstrap#withSslContextSource}).
     *
     * @return the tunnel port's TLS, or null for the listener's
     */
    public SslContextSource tls() {
        return tls;
    }

    /** {@return what decides whether an agent may open a tunnel, and for which backend} */
    public TunnelAuthenticator authenticator() {
        return authenticator;
    }

    /** {@return whether agents may upgrade without TLS, sending their credentials in the clear: for tests only} */
    public boolean allowPlaintextForTests() {
        return allowPlaintextForTests;
    }

    /** {@return how often the relay pings an agent on an idle tunnel (HTTP/2 {@code PING})} */
    public Duration keepaliveInterval() {
        return keepaliveInterval;
    }

    /** {@return how long the relay waits for a ping's answer before it closes the tunnel} */
    public Duration pingAckTimeout() {
        return pingAckTimeout;
    }

    /**
     * How many upgrades from one address may fail in a minute (refused by the authenticator, or
     * malformed); once that many have, the relay refuses that address's upgrades with {@code 429}
     * for the rest of the minute, without asking the authenticator. An upgrade being authenticated
     * counts until it succeeds, so concurrent upgrades cannot ask the authenticator more often. It
     * is also how many upgrades an address may have in progress at once: the relay closes a
     * connection beyond that as it accepts it. An HTTP/2 connection to the tunnel port is one
     * whenever it has no tunnel. An IPv6 address counts for its {@code /64}.
     *
     * @return the failed upgrades allowed per address and minute
     */
    public int maxUpgradeAttemptsPerAddress() {
        return maxUpgradeAttemptsPerAddress;
    }

    /**
     * How many tunnels any backend may have at once, unless {@link #backendMaxTunnels()} names it
     * ({@link #maxTunnels(String)}), or 0 (the default) for {@value #HASHED_MAX_TUNNELS} for a
     * backend with {@linkplain #hashPolicies(String) hash policies} and no limit for one without.
     *
     * @return the tunnels a backend may have, or 0 for the default
     */
    public int maxTunnelsPerBackend() {
        return maxTunnelsPerBackend;
    }

    /**
     * The tunnels a backend with hash policies may have at once when no limit is set for it
     * ({@link #maxTunnels(String)}): its ring of agents has 160 points for each member.
     */
    public static final int HASHED_MAX_TUNNELS = 1024;

    /**
     * The backends whose tunnels are limited otherwise than by {@link #maxTunnelsPerBackend()}
     * ({@link BackendBuilder#maxTunnels}), in insertion order; empty by default.
     *
     * @return backend names to the tunnels each may have
     */
    public Map<String, Integer> backendMaxTunnels() {
        return backendMaxTunnels;
    }

    /**
     * How many tunnels {@code backend} may have at once: its own limit ({@link
     * BackendBuilder#maxTunnels}), else {@link #maxTunnelsPerBackend()} when set, else {@value
     * #HASHED_MAX_TUNNELS} when it has {@linkplain #hashPolicies(String) hash policies}, else no
     * limit. The relay refuses an upgrade beyond it with {@code 503}, after authenticating it and
     * before the {@code 101}, counting it in {@code reverse_tunnel.<backend>.cx_overflow}. The
     * tunnels counted are those open (going away included, until they close) and those being
     * taken over.
     *
     * @return the limit, or 0 for none
     */
    public int maxTunnels(String backend) {
        Integer own = backendMaxTunnels.get(backend);
        if (own != null) return own;
        if (maxTunnelsPerBackend > 0) return maxTunnelsPerBackend;
        return hashPolicies(backend).isEmpty() ? 0 : HASHED_MAX_TUNNELS;
    }

    /**
     * How many tunnels one agent identity ({@link TunnelPrincipal#agentId()}: one credential, a
     * token or a certificate) may have at once, over all its backends and instances, or 0 (the
     * default) for no limit. The relay refuses an upgrade beyond it as beyond {@link
     * #maxTunnels(String)}. Agents that share a credential share the limit: replicas that all use
     * one token are one identity.
     *
     * @return the tunnels an agent identity may have, or 0 for no limit
     */
    public int maxTunnelsPerAgent() {
        return maxTunnelsPerAgent;
    }

    /**
     * The backend of user requests that routing assigns none, or null (the default) when such
     * requests are answered {@code 502} ({@link ProxyFailure.NoRoute}).
     *
     * @return the default backend, or null
     */
    public String defaultBackend() {
        return defaultBackend;
    }

    /**
     * The rules that pick the backend of each user request, in the order they are tried (see
     * {@link Builder#route}); empty (the default) when every request goes to the {@linkplain
     * #defaultBackend() default backend}.
     *
     * @return the routes, unmodifiable
     */
    public List<Route> routes() {
        return routes;
    }

    /**
     * The backends declared with {@link Builder#backends}, which users may reach by a {@linkplain
     * Route.HostSuffix host suffix}, a {@linkplain Route.Header header} or the {@linkplain Route.Flow
     * flow} even while they have no agent connected.
     *
     * @return the declared backends, unmodifiable; empty by default
     */
    public Set<String> backends() {
        return backends;
    }

    /**
     * The backends this relay knows whether or not an agent of theirs is connected: those {@link
     * Builder#backends} or {@link Builder#backend} declares, those a {@link Route.Host} or {@link
     * Route.PathPrefix} names, the {@linkplain #defaultBackend() default backend}, and those the
     * {@linkplain #authenticator() authenticator} has tokens for ({@link TunnelTokens#backends()},
     * also inside {@link TunnelAuthenticator#anyOf}). A {@link Route.HostSuffix}, {@link Route.Header} or {@link
     * Route.Flow} that names a
     * backend outside this set, which has no agent connected either, is answered {@code 404}
     * ({@link ProxyFailure.UnknownBackend}); one in it without an agent, {@code 503} ({@link
     * ProxyFailure.NoTunnelAgent}).
     *
     * @return the known backends, unmodifiable
     */
    public Set<String> knownBackends() {
        return knownBackends;
    }

    /**
     * What authenticates users after routing, for non-public backends ({@link
     * Builder#userAuthenticator}); null (the default) when no per-backend user authenticator is
     * set.
     *
     * @return the user authenticator, or null
     */
    public ProxyAuthenticator userAuthenticator() {
        return userAuthenticator;
    }

    /**
     * The per-backend access rules explicitly configured with {@link Builder#backend} or {@link
     * Builder#backendAccess}, in insertion order; empty by default. See {@link #access(String)} for
     * the effective rule of a backend that has no entry here.
     *
     * @return backend names to their access rules, unmodifiable
     */
    public Map<String, Access> backendAccess() {
        return backendAccess;
    }

    /**
     * The access rule in effect for {@code backend}: its configured rule if present in {@link
     * #backendAccess()}, else {@link Access#AUTHENTICATED} when {@link #userAuthenticator()} is set
     * and {@link Access#PUBLIC} otherwise.
     *
     * @param backend the backend's name
     * @return the effective access rule
     * @throws NullPointerException if {@code backend} is null
     */
    public Access access(String backend) {
        Objects.requireNonNull(backend, "backend");
        Access rule = backendAccess.get(backend);
        if (rule != null) return rule;
        return userAuthenticator != null ? Access.AUTHENTICATED : Access.PUBLIC;
    }

    /**
     * The hash policies configured with {@link BackendBuilder#hashPolicies} or {@link
     * Builder#backendHashPolicies}, by backend, in insertion order; empty by default.
     *
     * @return backend names to their policies, unmodifiable
     */
    public Map<String, List<HashPolicy>> backendHashPolicies() {
        return backendHashPolicies;
    }

    /**
     * How the relay balances {@code backend}'s requests over its agents: by the hash of what these
     * policies take from each request ({@link BackendBuilder#hashPolicies}), or, empty (the
     * default), to the agent with the fewest streams.
     *
     * @param backend the backend's name
     * @return the policies, unmodifiable; empty for none
     * @throws NullPointerException if {@code backend} is null
     */
    public List<HashPolicy> hashPolicies(String backend) {
        Objects.requireNonNull(backend, "backend");
        return backendHashPolicies.getOrDefault(backend, List.of());
    }

    /**
     * The CA certificates that agents' client certificates are verified against; empty (the
     * default) when the relay asks agents for no certificate. See {@link Builder#agentTrust}.
     *
     * @return the trusted CA certificates, unmodifiable
     */
    public List<X509Certificate> agentTrust() {
        return agentTrust;
    }

    /**
     * Whether the tunnel port refuses, at the TLS handshake, an agent without a valid client
     * certificate ({@code needClientAuth}) rather than only asking for one ({@code
     * wantClientAuth}): when it has {@link #agentTrust()} and the authenticator accepts nothing
     * but certificates (a {@link CertificateTunnelAuthenticator}, or an {@link
     * TunnelAuthenticator#anyOf} of only those).
     *
     * @return whether a client certificate is required
     */
    public boolean agentCertificateRequired() {
        return !agentTrust.isEmpty() && AnyTunnelAuthenticator.certificatesOnly(authenticator);
    }

    /**
     * Checks a tunnel path (see {@link Builder#tunnelPath}).
     *
     * @param path the path
     * @param what what the path is, for the error message
     * @return the path
     * @throws IllegalArgumentException if the path is not a tunnel path
     */
    static String checkTunnelPath(String path, String what) {
        Objects.requireNonNull(path, "path");
        if (!PATH.matcher(path).matches()) {
            throw new IllegalArgumentException(what + " must be /segment[/segment...] of URI path characters, without"
                    + " a query, and with percent-encodings as % and two upper-case hex digits: \"" + path + "\"");
        }
        for (String segment : path.substring(1).split("/")) {
            if (segment.equals(".") || segment.equals("..")) {
                throw new IllegalArgumentException(what + " has a . or .. segment: \"" + path + "\"");
            }
        }
        for (int i = path.indexOf('%'); i >= 0; i = path.indexOf('%', i + 3)) {
            char c = (char) Integer.parseInt(path.substring(i + 1, i + 3), 16);
            boolean unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || "-._~".indexOf(c) >= 0;
            String encoding = path.substring(i, i + 3);
            if (unreserved) {
                throw new IllegalArgumentException(what + " percent-encodes an unreserved character (" + encoding
                        + "), which path normalization decodes; write the character itself: \"" + path + "\"");
            }
            if (c == '/' || c == '\\') {
                throw new IllegalArgumentException(what + " percent-encodes a slash or backslash (" + encoding
                        + "), which a relay that normalizes paths refuses or turns into a separator: \"" + path + "\"");
            }
        }
        return path;
    }

    @Override
    public String toString() {
        return "RelayOptions[tunnelPort=" + tunnelPort + (sameListener ? ", sameListener=true" : "")
                + (invertingProxy != null ? ", invertingProxy=" + invertingProxy : "")
                + ", tunnelPath=" + tunnelPath
                + ", tls=" + (tls == null ? "listener" : tls.getClass().getName())
                + ", authenticator=" + authenticator + ", allowPlaintextForTests=" + allowPlaintextForTests
                + ", keepaliveInterval=" + keepaliveInterval + ", pingAckTimeout=" + pingAckTimeout
                + ", maxUpgradeAttemptsPerAddress=" + maxUpgradeAttemptsPerAddress
                + ", maxTunnelsPerBackend=" + maxTunnelsPerBackend + ", maxTunnelsPerAgent=" + maxTunnelsPerAgent
                + ", defaultBackend=" + defaultBackend
                + (routes.isEmpty() ? "" : ", routes=" + routes)
                + (backends.isEmpty() ? "" : ", backends=" + backends)
                + (userAuthenticator == null ? "" : ", userAuthenticator=" + userAuthenticator.getClass().getName())
                + (backendAccess.isEmpty() ? "" : ", backendAccess=" + backendAccess)
                + (backendHashPolicies.isEmpty() ? "" : ", backendHashPolicies=" + backendHashPolicies)
                + (backendMaxTunnels.isEmpty() ? "" : ", backendMaxTunnels=" + backendMaxTunnels)
                + (agentTrust.isEmpty() ? "" : ", agentTrust=" + agentTrust.stream()
                        .map(c -> c.getSubjectX500Principal().getName()).toList()) + "]";
    }

    /**
     * Who may reach a relay's backend ({@link BackendBuilder#access}): {@link #PUBLIC} (open
     * without credentials), {@link #AUTHENTICATED} (any user accepted by {@link
     * Builder#userAuthenticator}, or set by a {@code clientToProxyRequest} filter), or {@link
     * #users(Collection)} (only the named users; any other authenticated user receives {@code
     * 403}).
     */
    public sealed interface Access {

        /** Open without credentials: the relay's user authenticator is not called. */
        Access PUBLIC = new Public();

        /** Any authenticated user: accepted by the user authenticator, or named by a {@code clientToProxyRequest} filter. */
        Access AUTHENTICATED = new Authenticated();

        /**
         * Only the named users may reach the backend; any other authenticated user is answered
         * {@code 403 Forbidden}. User names are compared exactly (case-sensitive).
         *
         * @param users the allowed user names; must be non-empty with no null or blank names
         * @return the access rule
         * @throws IllegalArgumentException if {@code users} is empty or a name is blank
         * @throws NullPointerException if {@code users} or a name is null
         */
        static Access users(Collection<String> users) {
            return new Users(checkUsers(users));
        }

        /**
         * Only the named users may reach the backend; see {@link #users(Collection)}.
         *
         * @param users the allowed user names; must be non-empty with no null or blank names
         * @return the access rule
         * @throws IllegalArgumentException if {@code users} is empty or a name is blank
         * @throws NullPointerException if {@code users} or a name is null
         */
        static Access users(String... users) {
            Objects.requireNonNull(users, "users");
            Set<String> set = new LinkedHashSet<>();
            for (String u : users) {
                Objects.requireNonNull(u, "a user name");
                if (u.isBlank()) throw new IllegalArgumentException("an allowed user name must not be blank");
                set.add(u);
            }
            return new Users(set);
        }

        /** {@link Access#PUBLIC}: open without credentials. */
        record Public() implements Access {
            @Override
            public String toString() {
                return "public";
            }
        }

        /** {@link Access#AUTHENTICATED}: any authenticated user. */
        record Authenticated() implements Access {
            @Override
            public String toString() {
                return "authenticated";
            }
        }

        /**
         * {@link Access#users(Collection)}: only users in {@code users}.
         *
         * @param users the allowed user names, unmodifiable and non-empty
         */
        record Users(Set<String> users) implements Access {
            /**
             * Checks that {@code users} is non-empty and contains no null or blank names.
             *
             * @param users the allowed user names
             */
            public Users {
                users = checkUsers(users);
            }

            @Override
            public String toString() {
                return "users:" + String.join(",", users);
            }
        }

        private static Set<String> checkUsers(Collection<String> users) {
            Objects.requireNonNull(users, "users");
            Set<String> checked = new LinkedHashSet<>();
            for (String u : users) {
                Objects.requireNonNull(u, "a user name");
                if (u.isBlank()) {
                    throw new IllegalArgumentException("an allowed user name must not be blank");
                }
                checked.add(u);
            }
            if (checked.isEmpty()) {
                throw new IllegalArgumentException("Access.users needs at least one user name");
            }
            return Collections.unmodifiableSet(checked);
        }
    }

    /** Configures per-backend settings on a {@link Builder} ({@link Builder#backend}). */
    public static final class BackendBuilder {
        private final Builder parent;
        private final String backend;

        private BackendBuilder(Builder parent, String backend) {
            this.parent = parent;
            this.backend = backend;
        }

        /**
         * Sets who may reach this backend ({@link Access#PUBLIC}, {@link Access#AUTHENTICATED}, or
         * {@link Access#users(Collection)}), replacing any earlier rule for it.
         *
         * @param access the access rule
         * @return the relay options builder
         * @throws NullPointerException if {@code access} is null
         */
        public Builder access(Access access) {
            parent.backendAccess.put(backend, Objects.requireNonNull(access, "access"));
            return parent;
        }

        /**
         * Balances this backend's requests over its agents by hash, replacing any earlier
         * policies for it: each request's hash is made from what {@code policies} take from it,
         * in order, as a reverse proxy route's are ({@link HashPolicy}), and goes to the same
         * member of a consistent-hash ring of the backend's agents while that member stays. A
         * member is an agent instance: the tunnels of one {@link AgentOptions#instance()} of the
         * same agent identity, kept across their reconnects, or a single tunnel whose agent named
         * no instance. The request goes on the member's tunnel with the fewest streams; when the
         * member has none with room, or the request has no hash (no policy found a value), on
         * the backend's tunnel with the fewest streams, as without policies. A cookie policy
         * with a TTL gives a request without the cookie one, in a {@code Set-Cookie} on its
         * response. Empty (the default) balances by fewest streams alone.
         *
         * @param policies the policies, in order; empty for none
         * @return the relay options builder
         * @throws IllegalArgumentException if more than one policy gives a cookie ({@link
         *     HashPolicy#cookie(String, Duration, String)}): a response sets one
         * @throws NullPointerException if the list or a policy is null
         */
        public Builder hashPolicies(List<HashPolicy> policies) {
            List<HashPolicy> checked = checkHashPolicies(backend, policies);
            if (checked.isEmpty()) parent.backendHashPolicies.remove(backend);
            else parent.backendHashPolicies.put(backend, checked);
            return parent;
        }

        /**
         * How many tunnels this backend may have at once, in place of {@link
         * Builder#maxTunnelsPerBackend}.
         *
         * @param tunnels from 1 to {@value RelayOptions#MAX_TUNNELS}
         * @return the relay options builder
         * @throws IllegalArgumentException if {@code tunnels} is out of range
         */
        public Builder maxTunnels(int tunnels) {
            parent.backendMaxTunnels.put(backend, checkMaxTunnels(tunnels, "maxTunnels"));
            return parent;
        }
    }

    /**
     * The most tunnels a backend or an agent may be allowed: a backend's ring of agents has {@code
     * 160} points for each, so that many keep it at most a few megabytes.
     */
    public static final int MAX_TUNNELS = 16384;

    private static int checkMaxTunnels(int tunnels, String what) {
        if (tunnels < 1 || tunnels > MAX_TUNNELS) {
            throw new IllegalArgumentException(what + " must be from 1 to " + MAX_TUNNELS + ": " + tunnels);
        }
        return tunnels;
    }

    /**
     * A rule that picks the backend of a user request ({@link Builder#route}). Make one with
     * {@link #hostSuffix}, {@link #host}, {@link #pathPrefix}, {@link #header} or {@link #flow},
     * or from its text with {@link #parse}.
     */
    public sealed interface Route {

        /** The header {@link #header()} reads: {@value}. */
        String BACKEND_HEADER = "MicroProxy-Backend";

        /**
         * Routes {@code <backend><suffix>} to {@code <backend>}: with the suffix {@code
         * .relay.example.com}, a request for {@code notebooks.relay.example.com} goes to {@code
         * notebooks}. The host is the request's {@code Host} (HTTP/2 and HTTP/3 {@code
         * :authority}), compared without its port or a final dot and in lower case. Only one
         * label counts: {@code a.b.relay.example.com} does not match, and neither does a label
         * that is not a backend name, so the next route is tried.
         *
         * @param suffix the suffix, starting with a dot, such as {@code .relay.example.com}
         * @return the route
         * @throws IllegalArgumentException if the suffix is not a dot followed by a host name
         */
        static Route hostSuffix(String suffix) {
            return new HostSuffix(suffix);
        }

        /**
         * Routes requests for one host to {@code backend}: compared as {@link #hostSuffix} does,
         * without the port and in lower case.
         *
         * @param host the host name, such as {@code notebooks.example.com}
         * @param backend the backend's name
         * @return the route
         * @throws IllegalArgumentException if the host is not a host name or the backend not a
         *     backend name
         */
        static Route host(String host, String backend) {
            return new Host(host, backend);
        }

        /**
         * Routes requests whose path is {@code prefix} or below it to {@code backend}, passing
         * the path on as it is (normalized). See {@link PathPrefix}.
         *
         * @param prefix the prefix, such as {@code /nb/} (the same as {@code /nb})
         * @param backend the backend's name
         * @return the route
         * @throws IllegalArgumentException if the prefix is not a normalized absolute path other
         *     than {@code /}, or the backend not a backend name
         */
        static Route pathPrefix(String prefix, String backend) {
            return new PathPrefix(prefix, backend, false);
        }

        /**
         * Routes requests whose path is {@code prefix} or below it to {@code backend}, without
         * the prefix when {@code strip}: {@code /nb/tree?x=1} reaches the agent as {@code
         * /tree?x=1}. See {@link PathPrefix}.
         *
         * @param prefix the prefix, such as {@code /nb/} (the same as {@code /nb})
         * @param backend the backend's name
         * @param strip whether the prefix is removed from the path the agent gets
         * @return the route
         * @throws IllegalArgumentException if the prefix is not a normalized absolute path other
         *     than {@code /}, or the backend not a backend name
         */
        static Route pathPrefix(String prefix, String backend, boolean strip) {
            return new PathPrefix(prefix, backend, strip);
        }

        /**
         * Routes a request to the backend its {@value #BACKEND_HEADER} header names. See {@link
         * Header}.
         *
         * @return the route
         */
        static Route header() {
            return new Header(BACKEND_HEADER);
        }

        /**
         * Routes a request to the backend the header {@code name} names. See {@link Header}.
         *
         * @param name the header's name
         * @return the route
         * @throws IllegalArgumentException if the name is not a header name, or names a header
         *     the relay needs ({@code Host}, the framing and connection headers)
         */
        static Route header(String name) {
            return new Header(name);
        }

        /**
         * Routes a request to the backend a filter or script asked for. See {@link Flow}.
         *
         * @return the route
         */
        static Route flow() {
            return new Flow();
        }

        /**
         * A route from its text, as {@code --tunnel-routes} and the {@code tunnel_routes}
         * property give it:
         *
         * <ul>
         *   <li>{@code host-suffix:.relay.example.com} for {@link #hostSuffix};
         *   <li>{@code host:notebooks.example.com=notebooks} for {@link #host};
         *   <li>{@code path:/nb/=notebooks} for {@link #pathPrefix(String, String)}, and {@code
         *       path-strip:/nb/=notebooks} to remove the prefix;
         *   <li>{@code header} for {@link #header()}, and {@code header:X-Backend} for {@link
         *       #header(String)};
         *   <li>{@code flow} for {@link #flow()}.
         * </ul>
         *
         * @param text the route's text
         * @return the route
         * @throws IllegalArgumentException if the text is none of these, or its parts are invalid
         */
        static Route parse(String text) {
            Objects.requireNonNull(text, "text");
            String t = text.strip();
            if (t.equals("header")) return header();
            if (t.equals("flow")) return flow();
            int colon = t.indexOf(':');
            String kind = colon < 0 ? t : t.substring(0, colon);
            String rest = colon < 0 ? "" : t.substring(colon + 1);
            switch (kind) {
                case "header":
                    return header(rest);
                case "host-suffix":
                    return hostSuffix(rest);
                case "host", "path", "path-strip": {
                    int eq = rest.lastIndexOf('=');
                    if (eq < 0) {
                        throw new IllegalArgumentException("the route \"" + t + "\" needs =<backend> after the "
                                + (kind.equals("host") ? "host" : "path prefix"));
                    }
                    String value = rest.substring(0, eq);
                    String backend = rest.substring(eq + 1);
                    return kind.equals("host") ? host(value, backend)
                            : pathPrefix(value, backend, kind.equals("path-strip"));
                }
                default:
                    throw new IllegalArgumentException("not a route: \"" + t + "\" (expected host-suffix:<.suffix>,"
                            + " host:<host>=<backend>, path:<prefix>=<backend>, path-strip:<prefix>=<backend>,"
                            + " header, header:<name> or flow)");
            }
        }

        /**
         * Routes from their text, separated by commas or white space, in order (see {@link
         * #parse}).
         *
         * @param text the routes' text
         * @return the routes, unmodifiable; empty for blank text
         * @throws IllegalArgumentException if one of them is invalid
         */
        static List<Route> parseAll(String text) {
            List<Route> out = new ArrayList<>();
            for (String part : text.split("[,\\s]+")) {
                if (!part.isEmpty()) out.add(parse(part));
            }
            return List.copyOf(out);
        }

        /**
         * {@link Route#hostSuffix}: {@code <backend><suffix>} goes to {@code <backend>}.
         *
         * @param suffix the suffix, in lower case and starting with a dot
         */
        record HostSuffix(String suffix) implements Route {
            /**
             * Checks the suffix and puts it in lower case.
             *
             * @param suffix the suffix, starting with a dot
             */
            public HostSuffix {
                Objects.requireNonNull(suffix, "suffix");
                if (!suffix.startsWith(".")) {
                    throw new IllegalArgumentException("a host suffix starts with a dot: \"" + suffix + "\"");
                }
                suffix = "." + checkHost(suffix.substring(1), "a host suffix");
            }

            @Override
            public String toString() {
                return "host-suffix:" + suffix;
            }
        }

        /**
         * {@link Route#host}: requests for {@code host} go to {@code backend}.
         *
         * @param host the host name, in lower case, without a port
         * @param backend the backend's name
         */
        record Host(String host, String backend) implements Route {
            /**
             * Checks the host and the backend and puts the host in lower case.
             *
             * @param host the host name
             * @param backend the backend's name
             */
            public Host {
                host = checkHost(Objects.requireNonNull(host, "host"), "a route's host");
                TunnelPrincipal.checkBackend(backend, "a route's backend");
            }

            @Override
            public String toString() {
                return "host:" + host + "=" + backend;
            }
        }

        /**
         * {@link Route#pathPrefix}: requests whose path is {@code prefix} or below it go to {@code
         * backend}. The prefix matches whole segments, so {@code /nb} (or {@code /nb/}) matches
         * {@code /nb}, {@code /nb/} and {@code /nb/tree}, but not {@code /nbx}.
         *
         * <p>The relay matches the path after normalizing it as URL rules do ({@link
         * org.microproxy.extras.FlowFilter#normalizedPath}): escapes of unreserved characters
         * decoded, dot segments removed. So {@code /nb/../admin} and {@code /nb/%2e%2e/admin} are
         * {@code /admin}, never under {@code /nb}. A request a path prefix route decides goes to
         * the agent with that normalized path (and its query). Escaped slashes and backslashes
         * ({@code %2F}, {@code %5C}) stay escaped, so {@code /nb%2F..} is not under {@code /nb}
         * either; a request whose route would change if they, or a raw backslash, were slashes is
         * refused with {@code 400}, since its backend might read them so.
         *
         * @param prefix the prefix, normalized and without a trailing slash, such as {@code /nb}
         * @param backend the backend's name
         * @param strip whether the agent gets the path without the prefix ({@code /} for the
         *     prefix itself)
         */
        record PathPrefix(String prefix, String backend, boolean strip) implements Route {
            /**
             * Checks the prefix and the backend, and drops the prefix's trailing slash.
             *
             * @param prefix the prefix
             * @param backend the backend's name
             * @param strip whether the agent gets the path without the prefix
             */
            public PathPrefix {
                Objects.requireNonNull(prefix, "prefix");
                String bare = prefix.endsWith("/") ? prefix.substring(0, prefix.length() - 1) : prefix;
                if (bare.isEmpty()) {
                    throw new IllegalArgumentException("a path prefix route needs a prefix other than /:"
                            + " route every request with RelayOptions.Builder.defaultBackend instead");
                }
                prefix = checkTunnelPath(bare, "a path prefix");
                TunnelPrincipal.checkBackend(backend, "a route's backend");
            }

            @Override
            public String toString() {
                return (strip ? "path-strip:" : "path:") + prefix + "=" + backend;
            }
        }

        /**
         * {@link Route#header}: a request goes to the backend the header {@code name} names. It
         * is the relay's routing hook: the header may come from the user, or from a {@code
         * clientToProxyRequest} filter or a script's {@code on_request}, which run before routing
         * and so may set it (a filter that alone decides should also remove the user's). A
         * request without the header, or with an empty one, is left to the next route. The value
         * is a backend name, compared in lower case; a request with more than one is refused
         * with {@code 400}. The relay removes the header before the request goes down a tunnel.
         *
         * @param name the header's name
         */
        record Header(String name) implements Route {
            private static final Pattern TOKEN = Pattern.compile("[!#$%&'*+\\-.^_`|~0-9A-Za-z]+");
            private static final Set<String> RESERVED = Set.of("host", "content-length", "transfer-encoding",
                    "connection", "upgrade", "te", "trailer", "keep-alive", "proxy-connection");

            /**
             * Checks the name.
             *
             * @param name the header's name
             */
            public Header {
                Objects.requireNonNull(name, "name");
                if (!TOKEN.matcher(name).matches()) {
                    throw new IllegalArgumentException("not a header name: \"" + name + "\"");
                }
                if (RESERVED.contains(name.toLowerCase(Locale.ROOT))) {
                    throw new IllegalArgumentException("the relay cannot route by, and remove, the header " + name);
                }
            }

            @Override
            public String toString() {
                return "header:" + name;
            }
        }

        /**
         * {@link Route#flow}: a request goes to the backend a {@code clientToProxyRequest} filter
         * ({@link FlowContext#requestTunnelBackend}) or a script's {@code on_request} ({@code
         * ctx.tunnel_backend = "grafana"}) asked for, which run before routing. Unlike a {@link
         * Header}, the user cannot ask: only the proxy's own filters and scripts can. A request
         * none of them asked a backend for is left to the next route.
         */
        record Flow() implements Route {
            @Override
            public String toString() {
                return "flow";
            }
        }
    }

    /** A host name for a route: letters, digits, {@code -}, {@code _} and dots, in lower case, without a final dot. */
    private static final Pattern HOST = Pattern.compile("[a-z0-9_-]+(?:\\.[a-z0-9_-]+)*");

    static String checkHost(String host, String what) {
        String h = host.toLowerCase(Locale.ROOT);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (!HOST.matcher(h).matches()) {
            throw new IllegalArgumentException(what + " is not a host name (letters, digits, '-', '_' and dots): \""
                    + host + "\"");
        }
        return h;
    }

    /** Builds {@link RelayOptions}. */
    public static final class Builder {
        private int tunnelPort = -1;
        private boolean sameListener;
        private InvertingProxyOptions invertingProxy;
        private String tunnelPath = DEFAULT_TUNNEL_PATH;
        private SslContextSource tls;
        private TunnelAuthenticator authenticator;
        private boolean allowPlaintextForTests;
        private Duration keepaliveInterval = Duration.ofSeconds(20);
        private Duration pingAckTimeout = Duration.ofSeconds(10);
        private int maxUpgradeAttemptsPerAddress = 10;
        private int maxTunnelsPerBackend;
        private int maxTunnelsPerAgent;
        private Map<String, Integer> backendMaxTunnels = new LinkedHashMap<>();
        private String defaultBackend;
        private List<X509Certificate> agentTrust = List.of();
        private List<Route> routes = new ArrayList<>();
        private Set<String> backends = Set.of();
        private ProxyAuthenticator userAuthenticator;
        private Map<String, Access> backendAccess = new LinkedHashMap<>();
        private Map<String, List<HashPolicy>> backendHashPolicies = new LinkedHashMap<>();

        private Builder() {}

        /**
         * Agents connect on a port of their own (-1, the default, for none: agents then connect
         * only on the proxy's listener, with {@link #sameListener}).
         *
         * @param port the port, 0 for any free one, or -1 for none
         * @return this builder
         * @throws IllegalArgumentException if the port is below -1 or above 65535
         */
        public Builder tunnelPort(int port) {
            if (port < -1 || port > 65535) throw new IllegalArgumentException("invalid tunnel port: " + port);
            tunnelPort = port;
            return this;
        }

        /**
         * Lets agents upgrade on the proxy's user listener too (off by default), at the
         * {@linkplain #tunnelPath tunnel path}, beside the {@linkplain #tunnelPort tunnel port}
         * if there is one. The listener's HTTP/1.1 parser reads each request head; one that
         * upgrades to {@code microproxy-tunnel/1}, at any path and with any method, is an agent's,
         * taken before the request is traced, authenticated as a user's, filtered or routed, and is
         * answered as on the tunnel port: a {@code GET} for exactly the tunnel path goes to the
         * tunnel's {@linkplain #authenticator authenticator}, for {@code 101} or a refusal; one at
         * another path is refused {@code 404}, never forwarded with its credentials. After a
         * refusal the relay closes the connection. It is refused
         * with {@code 400} when a byte follows its head, which the agent must not send before
         * the {@code 101}. Such upgrades count towards the {@link #maxUpgradeAttemptsPerAddress
         * limit on attempts per address}, as on the tunnel port.
         *
         * <p>Any other request (no such upgrade) whose path is the tunnel path (after normalization, with any
         * method, over HTTP/1.1, HTTP/2 or HTTP/3) is answered {@code 404}, before the
         * authenticator, the filters and routing: it never reaches a backend.
         *
         * <p>An agent that negotiated {@code h2} ({@link AgentOptions#http2()}) asks with an extended
         * {@code CONNECT} for {@code microproxy-tunnel} (RFC 8441), which is taken and answered the same
         * way on its stream, {@code 200} in place of {@code 101}. Its connection stays a user's, and
         * goes on after a refusal, unless it had as many as an address may have failed attempts.
         *
         * <p>Agents send their credentials inside the listener's TLS ({@link
         * HttpProxyServerBootstrap#withSslContextSource}): starting fails without it unless {@link
         * #allowPlaintextForTests} is set, and with an h2c-only listener ({@link
         * HttpProxyServerBootstrap#withHttp2CleartextOnly}), even with a tunnel port. {@link
         * #agentTrust} applies to the tunnel port only: a client certificate the user listener asks
         * for ({@link HttpProxyServerBootstrap#withAuthenticateSslClients}) is verified against the
         * users' trust, so the authenticator is given the listener's TLS session without a peer
         * certificate ({@link TunnelHello#sslSession()}), and a {@link
         * CertificateTunnelAuthenticator} refuses every agent there. The listener's agents
         * authenticate with what their upgrade request carries, such as a bearer token. While the
         * relay drains or its listeners are stopped, their upgrades are refused {@code 503}.
         *
         * @param enabled whether the user listener takes agents
         * @return this builder
         */
        public Builder sameListener(boolean enabled) {
            sameListener = enabled;
            return this;
        }

        /**
         * Lets agents of google/inverting-proxy serve some of the relay's backends, on a port of
         * their own with the relay's TLS and {@link #authenticator}. Off by default.
         *
         * @param options the port and the backends, or null for none
         * @return this builder
         */
        public Builder invertingProxy(InvertingProxyOptions options) {
            invertingProxy = options;
            return this;
        }

        /**
         * The path agents ask to upgrade at (default {@link #DEFAULT_TUNNEL_PATH}): one or more
         * non-empty {@code /segment}s of URI path characters, without a query, and already in the
         * normal form path normalization gives (RFC 3986 section 6.2.2), so that it matches the
         * path agents send whether or not the relay normalizes paths: no {@code .} or {@code ..}
         * segments, and percent-encodings only as {@code %} and two upper-case hex digits, never
         * of an unreserved character (letters, digits and {@code -._~}, such as {@code %2E}) or of
         * a slash or backslash ({@code %2F}, {@code %5C}). With {@link #sameListener}, users'
         * requests for it are answered {@code 404}, never routed to a backend.
         *
         * @param path the path, such as {@code /.well-known/microproxy-tunnel}
         * @return this builder
         * @throws IllegalArgumentException if the path is not such a path
         */
        public Builder tunnelPath(String path) {
            tunnelPath = checkTunnelPath(path, "the tunnel path");
            return this;
        }

        /**
         * The TLS of the separate {@linkplain #tunnelPort tunnel port}; null (the default) uses the
         * listener's ({@link HttpProxyServerBootstrap#withSslContextSource}). Starting fails when
         * this is set without a tunnel port.
         *
         * @param tls the tunnel port's TLS, or null
         * @return this builder
         */
        public Builder tls(SslContextSource tls) {
            this.tls = tls;
            return this;
        }

        /**
         * What decides whether an agent may open a tunnel, and for which backend: {@link
         * TunnelTokens}, or one of the embedder's. Required.
         *
         * @param authenticator the authenticator
         * @return this builder
         */
        public Builder authenticator(TunnelAuthenticator authenticator) {
            this.authenticator = Objects.requireNonNull(authenticator, "authenticator");
            return this;
        }

        /**
         * Lets agents upgrade without TLS (off by default), sending their credentials in the
         * clear: for tests that run a relay and an agent in one process without certificates.
         *
         * @param allow whether plaintext upgrades are accepted
         * @return this builder
         */
        public Builder allowPlaintextForTests(boolean allow) {
            allowPlaintextForTests = allow;
            return this;
        }

        /**
         * How often the relay pings an agent on a tunnel without other traffic (default 20
         * seconds), so that NATs and load balancers on the way keep the connection, and a dead
         * agent is noticed. Starting fails unless it is below the proxy's idle timeout.
         *
         * @param interval the interval, positive
         * @return this builder
         */
        public Builder keepaliveInterval(Duration interval) {
            keepaliveInterval = positive(interval, "keepaliveInterval");
            return this;
        }

        /**
         * How long the relay waits for the answer to a ping (default 10 seconds) before it closes
         * the tunnel and sends the backend's new requests to its other agents.
         *
         * @param timeout the timeout, positive
         * @return this builder
         */
        public Builder pingAckTimeout(Duration timeout) {
            pingAckTimeout = positive(timeout, "pingAckTimeout");
            return this;
        }

        /**
         * How many upgrades from one address may fail in a minute (default 10) before the relay
         * refuses that address's upgrades with {@code 429} for the rest of the minute. Upgrades
         * that succeed do not count.
         *
         * @param attempts the failed upgrades allowed per address and minute, at least 1
         * @return this builder
         */
        public Builder maxUpgradeAttemptsPerAddress(int attempts) {
            if (attempts < 1) throw new IllegalArgumentException("maxUpgradeAttemptsPerAddress must be positive: " + attempts);
            maxUpgradeAttemptsPerAddress = attempts;
            return this;
        }

        /**
         * How many tunnels any backend may have at once, unless {@link BackendBuilder#maxTunnels}
         * sets its own: an upgrade beyond that is refused with {@code 503} ({@link
         * RelayOptions#maxTunnels(String)}). Unset, a backend with hash policies may have {@value
         * RelayOptions#HASHED_MAX_TUNNELS} and one without any number.
         *
         * @param tunnels from 1 to {@value RelayOptions#MAX_TUNNELS}
         * @return this builder
         * @throws IllegalArgumentException if {@code tunnels} is out of range
         */
        public Builder maxTunnelsPerBackend(int tunnels) {
            maxTunnelsPerBackend = checkMaxTunnels(tunnels, "maxTunnelsPerBackend");
            return this;
        }

        /**
         * How many tunnels one agent identity (one credential) may have at once, over all its
         * backends; unset (the default), any number. An upgrade beyond it is refused with {@code
         * 503} ({@link RelayOptions#maxTunnelsPerAgent()}).
         *
         * @param tunnels from 1 to {@value RelayOptions#MAX_TUNNELS}
         * @return this builder
         * @throws IllegalArgumentException if {@code tunnels} is out of range
         */
        public Builder maxTunnelsPerAgent(int tunnels) {
            maxTunnelsPerAgent = checkMaxTunnels(tunnels, "maxTunnelsPerAgent");
            return this;
        }

        /**
         * Replaces all per-backend limits on tunnels with {@code tunnels} (see {@link
         * BackendBuilder#maxTunnels}).
         *
         * @param tunnels backend names to the tunnels each may have; empty for none
         * @return this builder
         * @throws IllegalArgumentException if a backend name is invalid or a limit out of range
         * @throws NullPointerException if the map, a key or a value is null
         */
        public Builder backendMaxTunnels(Map<String, Integer> tunnels) {
            Objects.requireNonNull(tunnels, "tunnels");
            Map<String, Integer> checked = new LinkedHashMap<>();
            tunnels.forEach((b, n) -> checked.put(TunnelPrincipal.checkBackend(b, "a backend"),
                    checkMaxTunnels(Objects.requireNonNull(n, "tunnels"), "maxTunnels")));
            this.backendMaxTunnels = checked;
            return this;
        }

        /**
         * The backend of user requests that routing assigns none; null (the default) answers them
         * {@code 502}.
         *
         * @param backend a backend name (see {@link TunnelPrincipal}), or null
         * @return this builder
         * @throws IllegalArgumentException if the name is not a valid backend name
         */
        public Builder defaultBackend(String backend) {
            defaultBackend = backend == null ? null : TunnelPrincipal.checkBackend(backend, "defaultBackend");
            return this;
        }

        /**
         * Adds a rule that picks the backend of user requests, tried after those added before
         * it. For each request, after its {@code clientToProxyRequest} filters and scripts have
         * run, the relay tries the routes in order and the first that matches decides; when none
         * does, the request goes to the {@linkplain #defaultBackend default backend}, or is
         * answered {@code 502} ({@link ProxyFailure.NoRoute}) without one:
         *
         * <ul>
         *   <li>{@link Route#hostSuffix}: {@code <backend>.relay.example.com}, one label;
         *   <li>{@link Route#host}: one host name for one backend;
         *   <li>{@link Route#pathPrefix}: a path prefix, matched on the normalized path;
         *   <li>{@link Route#header}: the backend a header names ({@code MicroProxy-Backend}), set
         *       by the user or by a filter or script, the relay's routing hook;
         *   <li>{@link Route#flow}: the backend a filter or script asked for ({@link
         *       FlowContext#requestTunnelBackend}, a script's {@code ctx.tunnel_backend}).
         * </ul>
         *
         * <p>A route that names a backend the relay does not know ({@link #knownBackends()}) and
         * that has no agent connected is answered {@code 404} ({@link
         * ProxyFailure.UnknownBackend}). Before a request goes down a tunnel, the relay removes
         * every header a {@link Route.Header} reads, and {@code MicroProxy-Backend} whether or
         * not a route reads it, so the agent never sees how the request was routed.
         *
         * @param route the route
         * @return this builder
         * @throws NullPointerException if the route is null
         */
        public Builder route(Route route) {
            routes.add(Objects.requireNonNull(route, "route"));
            return this;
        }

        /**
         * Replaces the routes with {@code routes}, tried in their order (see {@link #route}).
         *
         * @param routes the routes; empty for none
         * @return this builder
         * @throws NullPointerException if the list or a route is null
         */
        public Builder routes(List<? extends Route> routes) {
            this.routes = new ArrayList<>(List.copyOf(routes));
            return this;
        }

        /**
         * Declares backends users may reach by a {@link Route.HostSuffix}, a {@link Route.Header}
         * or a {@link Route.Flow}, in addition to those the relay knows otherwise ({@link
         * RelayOptions#knownBackends()}), so that a request for one without a connected agent is
         * answered {@code 503} rather than {@code 404}: backends whose agents present client
         * certificates, say, which no token file lists. Replaces the backends declared before.
         *
         * @param backends backend names (see {@link TunnelPrincipal}); empty for none
         * @return this builder
         * @throws IllegalArgumentException if a name is not a valid backend name
         * @throws NullPointerException if the collection or a name is null
         */
        public Builder backends(Collection<String> backends) {
            Set<String> checked = new LinkedHashSet<>();
            for (String b : backends) checked.add(TunnelPrincipal.checkBackend(b, "a backend"));
            this.backends = Collections.unmodifiableSet(checked);
            return this;
        }

        /**
         * Configures settings for one backend, such as its {@linkplain BackendBuilder#access access
         * rule}. A backend named here is also a {@linkplain RelayOptions#knownBackends() known
         * backend}.
         *
         * @param name the backend's name (see {@link TunnelPrincipal})
         * @return a builder for that backend's settings
         * @throws IllegalArgumentException if {@code name} is not a valid backend name
         * @throws NullPointerException if {@code name} is null
         */
        public BackendBuilder backend(String name) {
            return new BackendBuilder(this, TunnelPrincipal.checkBackend(name, "a backend"));
        }

        /**
         * Replaces all per-backend access rules with {@code access} (see {@link
         * BackendBuilder#access}).
         *
         * @param access backend names to their access rules; empty for none
         * @return this builder
         * @throws IllegalArgumentException if a backend name is invalid
         * @throws NullPointerException if the map, a key, or a value is null
         */
        public Builder backendAccess(Map<String, Access> access) {
            Objects.requireNonNull(access, "access");
            Map<String, Access> checked = new LinkedHashMap<>();
            access.forEach((b, a) -> checked.put(TunnelPrincipal.checkBackend(b, "a backend"),
                    Objects.requireNonNull(a, "access")));
            this.backendAccess = checked;
            return this;
        }

        /**
         * Replaces all per-backend hash policies with {@code policies} (see {@link
         * BackendBuilder#hashPolicies}); a backend whose list is empty has none.
         *
         * @param policies backend names to their policies; empty for none
         * @return this builder
         * @throws IllegalArgumentException if a backend name is invalid, or more than one of a
         *     backend's policies gives a cookie
         * @throws NullPointerException if the map, a key, a list or a policy is null
         */
        public Builder backendHashPolicies(Map<String, List<HashPolicy>> policies) {
            Objects.requireNonNull(policies, "policies");
            Map<String, List<HashPolicy>> checked = new LinkedHashMap<>();
            policies.forEach((b, p) -> {
                String backend = TunnelPrincipal.checkBackend(b, "a backend");
                List<HashPolicy> list = checkHashPolicies(backend, p);
                if (!list.isEmpty()) checked.put(backend, list);
            });
            this.backendHashPolicies = checked;
            return this;
        }

        /**
         * Authenticates users after routing, for every backend whose {@linkplain
         * RelayOptions#access(String) access rule} is not {@link Access#PUBLIC}; null (the default)
         * authenticates none unless a {@code clientToProxyRequest} filter sets {@link
         * ClientDetails#setUserName(String)} on the exchange.
         *
         * <p>Unlike {@link HttpProxyServerBootstrap#withProxyAuthenticator}, which runs before
         * routing and answers {@code 407} for every backend, this authenticator runs after routing
         * (with {@link FlowContext#tunnelBackend()} already set), skips {@link Access#PUBLIC}
         * backends, authenticates every non-public request independently (never caching
         * authentication across keep-alive requests or HTTP/2 streams), and defaults to an
         * origin-style {@code 401 Unauthorized} with {@code WWW-Authenticate} when {@link
         * AuthResult#reject()} carries no response. A 2-arg {@link ProxyAuthenticator} that
         * inherits the default {@link ProxyAuthenticator#authenticate(org.microproxy.http.HttpRequest, FlowContext)}
         * (such as a lambda {@code (user, password) -> ...} or a Basic authenticator migrated from
         * {@code withProxyAuthenticator}) automatically reads HTTP Basic credentials from {@code
         * Authorization} (RFC 7617) rather than {@code Proxy-Authorization}. Use {@link
         * org.microproxy.extras.OriginBasicAuthenticator} for constant-time SHA-256 static user
         * tables, or override {@link ProxyAuthenticator#authenticate(org.microproxy.http.HttpRequest, FlowContext)}
         * (for example returning {@link AuthResult#reject(org.microproxy.http.HttpResponse)} for
         * Bearer tokens or passing a Starlark {@code ScriptedProxy} defining {@code
         * authenticate(req, ctx)}) for custom schemes.
         *
         * <p>The accepted user name is recorded on the exchange's {@link ClientDetails} (so {@code
         * MicroProxy-User} and {@code %MP_USER%} use it) and checked against the backend's {@link
         * Access} rule: an authenticated user not listed in {@link Access#users(Collection)} is
         * answered {@code 403 Forbidden}. Cannot be combined with {@link
         * HttpProxyServerBootstrap#withProxyAuthenticator} or an HTTP cache.
         *
         * @param authenticator the user authenticator, or null for none
         * @return this builder
         */
        public Builder userAuthenticator(ProxyAuthenticator authenticator) {
            this.userAuthenticator = authenticator;
            return this;
        }

        /**
         * The CA certificates agents' client certificates must chain to; none (the default) asks
         * agents for no certificate. With some, the {@linkplain #tunnelPort tunnel port} asks each
         * agent for a client certificate in the TLS handshake and verifies it against these CAs
         * (PKIX: the chain, validity dates, and an extended key usage, when present, that allows
         * {@code clientAuth}; revocation is not checked). An agent that presents a certificate
         * that does not verify fails the handshake; one that presents none goes on to the
         * authenticator, unless the authenticator accepts only certificates ({@link
         * RelayOptions#agentCertificateRequired()}), when it fails the handshake too. The verified
         * certificate is in {@link TunnelHello#sslSession()}, for {@link
         * CertificateTunnelAuthenticator} or an authenticator of the embedder's.
         *
         * <p>This applies to the tunnel port's own TLS only: the proxy's user listener asks its
         * clients for no certificate because of it. It needs a tunnel port, and TLS for it whose
         * {@link SslContextSource#getKeyMaterial} gives its certificate and key ({@link
         * org.microproxy.tls.KeyStoreSslContextSource} and {@link
         * org.microproxy.tls.SelfSignedSslContextSource} do): the relay builds the tunnel port's
         * TLS context from them and these CAs.
         *
         * @param anchors the trusted CA certificates; empty for none
         * @return this builder
         * @throws NullPointerException if the collection or a certificate is null
         */
        public Builder agentTrust(Collection<? extends X509Certificate> anchors) {
            agentTrust = List.copyOf(anchors);
            return this;
        }

        /**
         * Builds the options.
         *
         * @return the options
         * @throws IllegalStateException if no {@link #authenticator} was given; if {@link
         *     #agentTrust} is given without a {@link #tunnelPort}; or if the authenticator is or
         *     includes a {@link
         *     CertificateTunnelAuthenticator} without {@link #agentTrust}, which would leave it no
         *     verified certificate to accept
         */
        public RelayOptions build() {
            if (authenticator == null) {
                throw new IllegalStateException("a relay needs a TunnelAuthenticator (RelayOptions.Builder.authenticator),"
                        + " such as TunnelTokens");
            }
            if (!agentTrust.isEmpty() && tunnelPort < 0 && invertingProxy == null) {
                throw new IllegalStateException("agents' client certificates (RelayOptions.Builder.agentTrust) are asked"
                        + " for on a tunnel port of their own (RelayOptions.Builder.tunnelPort), never on the user listener");
            }
            if (agentTrust.isEmpty() && AnyTunnelAuthenticator.usesCertificates(authenticator)) {
                throw new IllegalStateException("a CertificateTunnelAuthenticator accepts certificates the relay verified;"
                        + " give RelayOptions.Builder.agentTrust the CAs that issue the agents' certificates");
            }
            if (invertingProxy != null) {
                for (String b : invertingProxy.backends()) {
                    if (!backendHashPolicies.getOrDefault(b, List.of()).isEmpty()) {
                        throw new IllegalStateException("the backend " + b + " has a hash policy, but its inverting-proxy"
                                + " agents take requests as they come: the relay cannot choose one");
                    }
                }
            }
            return new RelayOptions(this);
        }

        private static Duration positive(Duration d, String what) {
            Objects.requireNonNull(d, what);
            if (!d.isPositive()) throw new IllegalArgumentException(what + " must be positive: " + d);
            return org.microproxy.impl.Durations.capped(d);
        }
    }

    /** A backend's policies, checked: at most one gives a cookie, as a reverse proxy route's. */
    private static List<HashPolicy> checkHashPolicies(String backend, List<HashPolicy> policies) {
        List<HashPolicy> checked = List.copyOf(Objects.requireNonNull(policies, "policies"));
        if (checked.stream().filter(p -> p.cookieTtl().isPresent()).count() > 1) {
            throw new IllegalArgumentException("the backend " + backend + " has more than one hash policy that gives a"
                    + " cookie (ttl_ms): a response sets one");
        }
        return checked;
    }
}

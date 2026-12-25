package org.microproxy.impl;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.EncryptedPrivateKeyInfo;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.microproxy.AgentOptions;
import org.microproxy.CertificateTunnelAuthenticator;
import org.microproxy.HashPolicy;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.KeyMaterial;
import org.microproxy.NoProxyRules;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.InvertingProxyOptions;
import org.microproxy.RelayOptions;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TunnelAuthenticator;
import org.microproxy.TunnelPrincipal;
import org.microproxy.TunnelTokens;
import org.microproxy.extras.OriginBasicAuthenticator;

/**
 * The reverse-tunnel settings of the command line ({@code --mode relay}, {@code --mode
 * agent:<uri>}, {@code --tunnel-*}) and of a properties file ({@code mode=relay}, {@code
 * tunnel_*}), turned into the bootstrap's {@link RelayOptions} or {@link AgentOptions}. Both read
 * the same settings, named by their property keys; a flag is its key with dashes ({@code
 * tunnel_port} is {@code --tunnel-port}). Settings given on the command line change those of the
 * properties file one by one, as other flags do.
 *
 * <p>Public for {@link org.microproxy.Launcher}; not an API.
 */
public final class TunnelSettings {

    /** The keys only a relay takes. */
    static final List<String> RELAY_KEYS = List.of("tunnel_port", "tunnel_path", "tunnel_tokens", "tunnel_agent_ca",
            "tunnel_default_backend", "tunnel_routes", "tunnel_backends", "tunnel_user_auth", "tunnel_backend_access",
            "tunnel_hash_policy", "tunnel_max_tunnels", "tunnel_max_tunnels_per_agent", "tunnel_same_listener",
            "tunnel_inverting_proxy_port", "tunnel_inverting_proxy_path", "tunnel_inverting_proxy_backends");
    /** The keys only an agent takes. */
    static final List<String> AGENT_KEYS = List.of("tunnel_backend", "tunnel_instance", "tunnel_to", "tunnel_connections",
            "tunnel_token", "tunnel_token_file", "tunnel_token_env", "tunnel_client_cert", "tunnel_client_key",
            "tunnel_client_key_password", "tunnel_via", "tunnel_no_proxy", "tunnel_health_check",
            "tunnel_http2", "tunnel_forward_user", "tunnel_strip_authorization", "tunnel_tcp_ports");
    /** The keys both take. */
    static final List<String> SHARED_KEYS = List.of("tunnel_allow_plaintext");
    /** The keys that give an agent's token: at most one in each source. */
    private static final List<String> TOKEN_KEYS = List.of("tunnel_token", "tunnel_token_file", "tunnel_token_env");

    /** RFC 6750 section 2.1, {@code b64token}: what a relay's {@link TunnelTokens} accepts. */
    private static final Pattern B64TOKEN = Pattern.compile("[A-Za-z0-9\\-._~+/]+=*");
    /** Positive duration with an explicit unit: {@code 500ms}, {@code 5s}, {@code 1m}, {@code 2h}. */
    private static final Pattern DURATION = Pattern.compile("^(\\d+)(ms|s|m|h)$");
    /**
     * A PEM boundary banner: either a well-formed {@code -----BEGIN <label>-----} / {@code -----END
     * <label>-----} (groups 1 and 2) or any malformed {@code ----BEGIN}/{@code ----END} marker.
     */
    private static final Pattern PEM_BOUNDARY = Pattern.compile(
            "-----(BEGIN|END) ([A-Z0-9](?:[A-Z0-9 ]*[A-Z0-9])?)-----|-{4,}(?:BEGIN|END)[^\r\n]*");
    private static final Set<String> PEM_CERT_LABELS = Set.of("CERTIFICATE", "X509 CERTIFICATE");
    private static final Set<String> PEM_KEY_LABELS = Set.of(
            "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "EC PRIVATE KEY", "EC PARAMETERS", "RSA PRIVATE KEY");
    /** ASN.1 AlgorithmIdentifier for {@code rsaEncryption} ({@code 1.2.840.113549.1.1.1}) with NULL parameters. */
    private static final byte[] RSA_ALG_ID = {
            0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00
    };
    /** ASN.1 OID for {@code id-ecPublicKey} ({@code 1.2.840.10045.2.1}). */
    private static final byte[] EC_OID = {0x06, 0x07, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01};

    private static final Duration DEFAULT_HEALTH_INTERVAL = Duration.ofSeconds(5);
    private static final Duration DEFAULT_HEALTH_TIMEOUT = Duration.ofSeconds(2);
    private static final int DEFAULT_HEALTH_UNHEALTHY = 3;
    private static final int DEFAULT_HEALTH_HEALTHY = 2;

    private static final String BACKEND_RULE = "1 to 63 of a-z, 0-9, '-' and '_', starting with a letter or digit";
    /**
     * An agent's backend goes in {@code MicroProxy-Backend} ({@link TunnelHandshake#isBackendName}),
     * which takes no {@code _}: checked here, so the flag fails rather than the agent's start.
     */
    private static final String AGENT_BACKEND_RULE = "1 to 63 of a-z, 0-9 and '-', starting with a letter or digit";

    private TunnelSettings() {}

    /**
     * Every tunnel key, in the order the help and the references list them.
     *
     * @return the keys
     */
    public static List<String> keys() {
        List<String> keys = new ArrayList<>(RELAY_KEYS);
        keys.addAll(AGENT_KEYS);
        keys.addAll(SHARED_KEYS);
        return keys;
    }

    /**
     * Whether {@code mode} (a {@code --mode} or {@code mode=} value) is a tunnel mode: {@code
     * relay}, or {@code agent:} and relay URIs.
     *
     * @param mode the mode
     * @return whether it is {@code relay} or starts with {@code agent:}
     */
    public static boolean isTunnelMode(String mode) {
        String m = mode.strip();
        return m.equals("relay") || m.startsWith("agent:");
    }

    /**
     * The tunnel keys a properties file sets. Every key is looked up, set or not.
     *
     * @param p the properties
     * @return the keys set, with their values
     */
    static Map<String, String> read(Properties p) {
        Map<String, String> settings = new LinkedHashMap<>();
        for (String key : keys()) {
            if (p.containsKey(key)) settings.put(key, p.getProperty(key));
        }
        return settings;
    }

    /**
     * Makes {@code bootstrap} a relay or an agent from a tunnel mode and tunnel settings, keeping
     * the settings the bootstrap's relay or agent already has (from a properties file) where none
     * is given.
     *
     * @param bootstrap the bootstrap, a {@link DefaultHttpProxyServerBootstrap}
     * @param mode {@code relay}, {@code agent:<uri>[,<uri>...]}, or null to change the settings of
     *     the bootstrap's relay or agent, if it is one
     * @param settings the tunnel settings, by key (see {@link #keys()}); a flag without a value has
     *     {@code true}
     * @param commandLine whether the settings come from the command line, which names them as flags
     *     in errors, and warns of a token given on it
     * @param warnings where warnings go
     * @throws IllegalArgumentException if a setting is invalid, belongs to the other role, or is
     *     given without a tunnel mode, or a setting the role needs is missing
     */
    static void apply(HttpProxyServerBootstrap bootstrap, String mode, Map<String, String> settings,
            boolean commandLine, Consumer<String> warnings) {
        Names names = new Names(commandLine ? Set.copyOf(settings.keySet()) : Set.of(), commandLine);
        apply(bootstrap, mode, settings, names, warnings);
    }

    private static void apply(HttpProxyServerBootstrap bootstrap, String mode, Map<String, String> settings,
            Names names, Consumer<String> warnings) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        String m = mode == null ? null : mode.strip();
        boolean relay = m != null ? m.equals("relay") : b.relay != null;
        boolean agent = m != null ? m.startsWith("agent:") : b.agent != null;
        if (m != null && !relay && !agent) throw new IllegalArgumentException("not a tunnel mode: " + mode);
        if (!relay && !agent) {
            for (String key : settings.keySet()) {
                String needs = RELAY_KEYS.contains(key) ? names.modeLike(key, "relay")
                        : AGENT_KEYS.contains(key) ? names.modeLike(key, "agent:<uri>")
                        : names.modeLike(key, "relay") + " or " + names.modeLike(key, "agent:<uri>");
                throw new IllegalArgumentException(names.key(key) + " needs " + needs);
            }
            return;
        }
        List<String> others = relay ? AGENT_KEYS : RELAY_KEYS;
        for (String key : settings.keySet()) {
            if (others.contains(key)) {
                throw new IllegalArgumentException(names.key(key) + " is " + (relay ? "an agent's" : "a relay's")
                        + " setting (" + names.modeLike(key, relay ? "agent:<uri>" : "relay") + "), not "
                        + (relay ? "a relay's" : "an agent's"));
            }
        }
        if (relay) {
            b.relay = relay(b.relay, settings, names);
            b.agent = null;
        } else {
            b.agent = agent(b.agent, m, settings, names, warnings);
            b.relay = null;
        }
    }

    /**
     * The tunnel mode and settings of the launcher: those of its {@code --config} file and of its
     * flags, applied together once every flag is read, so that a setting the role needs may come
     * from either. A flag replaces the file's setting of the same name, and any of the three token
     * flags replaces the file's token. A {@code --mode} replaces the file's mode: one of the other
     * role, or no tunnel mode, drops the file's tunnel settings with it.
     *
     * <p>Public for {@link org.microproxy.Launcher}; not an API.
     */
    public static final class Sources {
        private String fileMode;
        private final Map<String, String> file = new LinkedHashMap<>();
        private boolean modeGiven;
        private String mode;
        private final Map<String, String> flags = new LinkedHashMap<>();

        /**
         * Reads a {@code --config} file, keeping its tunnel mode and settings for {@link #apply}.
         *
         * @param config the properties file
         * @param routes takes the file's clusters and routes, to apply with those of the flags
         * @param logQueryValues whether the file's loggers show the values in URLs' queries, whatever it says
         * @return a bootstrap with the file's other settings
         * @throws IOException if the file cannot be read
         */
        public HttpProxyServerBootstrap load(Path config, RouteSettings routes, boolean logQueryValues) throws IOException {
            return DefaultHttpProxyServerBootstrap.fromProperties(config, (m, s) -> {
                fileMode = m;
                file.putAll(s);
            }, routes, logQueryValues);
        }

        /**
         * A {@code --mode}: a tunnel mode, or another, which leaves the proxy no relay or agent.
         *
         * @param mode the flag's value
         */
        public void mode(String mode) {
            modeGiven = true;
            this.mode = isTunnelMode(mode) ? mode.strip() : null;
        }

        /**
         * A {@code --tunnel-*} flag.
         *
         * @param key the flag's key (see {@link #keys()})
         * @param value its value; {@code true} for a flag without one
         */
        public void set(String key, String value) {
            flags.put(key, value);
        }

        /**
         * A repeatable {@code --tunnel-*} flag: appends {@code value} to any earlier value from
         * the command line, separated by {@code separator}; still replaces any value from {@code
         * --config}.
         *
         * @param key the flag's key (see {@link #keys()})
         * @param value its value
         * @param separator the separator between repeated values
         */
        public void add(String key, String value, String separator) {
            flags.merge(key, value, (prev, next) -> prev + separator + next);
        }

        /**
         * Makes {@code bootstrap} a relay or an agent, if the file and the flags give a tunnel mode,
         * from the file's settings and the flags; errors name each setting as it was given.
         *
         * @param bootstrap the bootstrap {@link #load} returned, or a new one
         * @param warnings where warnings go
         * @throws IllegalArgumentException if a setting is invalid, belongs to the other role, or is
         *     given without a tunnel mode, or a setting the role needs is missing from both
         */
        public void apply(HttpProxyServerBootstrap bootstrap, Consumer<String> warnings) {
            String m = modeGiven ? mode : fileMode;
            boolean keepFile = !modeGiven || fileMode == null || (mode != null && isRelay(mode) == isRelay(fileMode));
            Map<String, String> settings = new LinkedHashMap<>();
            if (keepFile) {
                settings.putAll(file);
                if (TOKEN_KEYS.stream().anyMatch(flags::containsKey)) TOKEN_KEYS.forEach(settings::remove);
            }
            settings.putAll(flags);
            if (m == null && settings.isEmpty()) return;
            TunnelSettings.apply(bootstrap, m, settings, new Names(Set.copyOf(flags.keySet()), modeGiven), warnings);
        }

        private static boolean isRelay(String mode) {
            return mode.strip().equals("relay");
        }
    }

    private static RelayOptions relay(RelayOptions base, Map<String, String> s, Names names) {
        RelayOptions.Builder r = base != null ? base.toBuilder() : RelayOptions.builder();
        set(s, "tunnel_port", names, v -> r.tunnelPort(integer(v)));
        set(s, "tunnel_path", names, v -> r.tunnelPath(v.strip()));
        AtomicReference<TunnelTokens> tokens = new AtomicReference<>();
        set(s, "tunnel_tokens", names, v -> {
            Path file = Path.of(v.strip());
            try {
                TunnelTokens loaded = TunnelTokens.fromFile(file);
                tokens.set(loaded);
                return loaded;
            } catch (IOException e) {
                throw new IllegalArgumentException("cannot read " + file + ": " + e, e);
            }
        });
        AtomicReference<List<X509Certificate>> agentCas = new AtomicReference<>();
        set(s, "tunnel_agent_ca", names, v -> {
            List<X509Certificate> loaded = loadCertificates(Path.of(v.strip()));
            agentCas.set(loaded);
            return r.agentTrust(loaded);
        });
        if (tokens.get() != null && agentCas.get() != null) {
            r.authenticator(TunnelAuthenticator.anyOf(tokens.get(), CertificateTunnelAuthenticator.create()));
        } else if (tokens.get() != null) {
            if (base != null && !base.agentTrust().isEmpty()) {
                r.authenticator(TunnelAuthenticator.anyOf(tokens.get(), CertificateTunnelAuthenticator.create()));
            } else {
                r.authenticator(tokens.get());
            }
        } else if (agentCas.get() != null) {
            if (base != null && base.authenticator() instanceof TunnelTokens existing) {
                r.authenticator(TunnelAuthenticator.anyOf(existing, CertificateTunnelAuthenticator.create()));
            } else {
                r.authenticator(CertificateTunnelAuthenticator.create());
            }
        }
        set(s, "tunnel_default_backend", names, v -> r.defaultBackend(backend(v)));
        set(s, "tunnel_routes", names, v -> r.routes(RelayOptions.Route.parseAll(v)));
        set(s, "tunnel_backends", names, v -> r.backends(backends(v)));
        set(s, "tunnel_user_auth", names, v -> r.userAuthenticator(loadUserAuth(Path.of(v.strip()))));
        set(s, "tunnel_backend_access", names, v -> r.backendAccess(parseBackendAccess(v)));
        set(s, "tunnel_hash_policy", names, v -> r.backendHashPolicies(parseHashPolicies(v)));
        set(s, "tunnel_max_tunnels", names, v -> {
            Map<String, Integer> perBackend = new LinkedHashMap<>();
            Integer all = parseMaxTunnels(v, perBackend);
            if (all != null) r.maxTunnelsPerBackend(all);
            return r.backendMaxTunnels(perBackend);
        });
        set(s, "tunnel_max_tunnels_per_agent", names, v -> r.maxTunnelsPerAgent(integer(v)));
        set(s, "tunnel_same_listener", names, v -> r.sameListener(bool(v)));
        if (s.keySet().stream().anyMatch(k -> k.startsWith("tunnel_inverting_proxy_"))) {
            InvertingProxyOptions before = base != null ? base.invertingProxy() : null;
            InvertingProxyOptions.Builder p = before != null ? before.toBuilder() : InvertingProxyOptions.builder();
            set(s, "tunnel_inverting_proxy_port", names, v -> p.port(integer(v)));
            set(s, "tunnel_inverting_proxy_path", names, v -> p.path(v.strip()));
            set(s, "tunnel_inverting_proxy_backends", names, v -> p.backends(backends(v)));
            try {
                r.invertingProxy(p.build());
            } catch (IllegalStateException e) {
                throw new IllegalArgumentException(names.mode("relay") + ": " + e.getMessage() + " ("
                        + names.keyLikeMode("tunnel_inverting_proxy_port") + ", "
                        + names.keyLikeMode("tunnel_inverting_proxy_backends") + ")", e);
            }
        }
        set(s, "tunnel_allow_plaintext", names, v -> r.allowPlaintextForTests(bool(v)));
        if (base == null && tokens.get() == null && agentCas.get() == null) {
            throw new IllegalArgumentException(names.mode("relay") + " needs " + names.keyLikeMode("tunnel_tokens")
                    + " or " + names.keyLikeMode("tunnel_agent_ca"));
        }
        try {
            return r.build();
        } catch (IllegalStateException e) {
            throw new IllegalArgumentException(names.mode("relay") + ": " + e.getMessage(), e);
        }
    }

    private static AgentOptions agent(AgentOptions base, String mode, Map<String, String> s, Names names,
            Consumer<String> warnings) {
        AgentOptions.Builder a = base != null ? base.toBuilder() : AgentOptions.builder();
        if (mode != null) {
            String uris = mode.substring("agent:".length());
            try {
                a.relays(relays(uris));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(names.mode("agent:<uri>[,<uri>...]") + ": " + e.getMessage(), e);
            }
        }
        set(s, "tunnel_backend", names, v -> a.backend(agentBackend(v)));
        set(s, "tunnel_instance", names, v -> a.instance(v.strip()));
        set(s, "tunnel_to", names, v -> a.target(ReverseProxyMode.parse(v)));
        set(s, "tunnel_connections", names, v -> a.connections(integer(v)));
        List<String> tokens = TOKEN_KEYS.stream().filter(s::containsKey).toList();
        if (tokens.size() > 1) {
            throw new IllegalArgumentException(String.join(", ", tokens.stream().map(names::key).toList())
                    + ": give the agent's token one way only");
        }
        set(s, "tunnel_token", names, v -> {
            String token = checkToken(v.strip(), "the token");
            if (names.flags.contains("tunnel_token")) {
                warnings.accept("Warning: " + names.key("tunnel_token") + " puts the agent's token on the command line,"
                        + " where other users of this machine can read it (ps, /proc/<pid>/cmdline); use "
                        + "--tunnel-token-file or --tunnel-token-env instead");
            }
            return a.token(() -> token);
        });
        set(s, "tunnel_token_file", names, v -> a.token(fileToken(Path.of(v.strip()))));
        set(s, "tunnel_token_env", names, v -> {
            String variable = v.strip();
            String value = System.getenv(variable);
            if (value == null) throw new IllegalArgumentException("the environment variable " + variable + " is not set");
            String token = checkToken(value.strip(), "the environment variable " + variable);
            return a.token(() -> token);
        });
        applyClientKeyMaterial(a, s, names);
        ViaMode[] viaMode = {ViaMode.NONE};
        set(s, "tunnel_via", names, v -> {
            viaMode[0] = applyVia(a, v);
            return a;
        });
        boolean viaReplacedNoProxy = viaMode[0] == ViaMode.OFF
                || (viaMode[0] == ViaMode.ENV && names.flags.contains("tunnel_via"));
        if (!viaReplacedNoProxy || names.flags.contains("tunnel_no_proxy")) {
            set(s, "tunnel_no_proxy", names, v -> a.noProxy(NoProxyRules.parse(v)));
        }
        set(s, "tunnel_health_check", names, v -> a.healthCheck(parseHealthCheck(v)));
        set(s, "tunnel_allow_plaintext", names, v -> a.allowPlaintextForTests(bool(v)));
        set(s, "tunnel_http2", names, v -> a.http2(bool(v)));
        set(s, "tunnel_forward_user", names, v -> a.forwardUser(bool(v)));
        set(s, "tunnel_strip_authorization", names, v -> a.stripAuthorization(bool(v)));
        set(s, "tunnel_tcp_ports", names, v -> a.tcpPorts(ports(v)));
        if (base == null && !s.containsKey("tunnel_backend")) {
            throw new IllegalArgumentException(names.mode("agent:<uri>") + " needs " + names.keyLikeMode("tunnel_backend")
                    + ", the name of the backend the agent serves");
        }
        try {
            return a.build();
        } catch (IllegalStateException e) {
            throw new IllegalArgumentException(names.mode("agent:<uri>") + ": " + e.getMessage(), e);
        }
    }

    private enum ViaMode {
        NONE, PROXY, ENV, OFF
    }

    /**
     * Applies {@code tunnel_via}: {@code off}/{@code direct} (clears proxy and bypass rules),
     * {@code env} ({@link AgentOptions.Builder#viaEnvironment()}), or an {@code http(s)://} proxy
     * URI. Errors never repeat the input or password.
     */
    private static ViaMode applyVia(AgentOptions.Builder a, String value) {
        String text = value.strip();
        if (text.equalsIgnoreCase("off") || text.equalsIgnoreCase("direct")) {
            a.via(null).noProxy(NoProxyRules.none());
            return ViaMode.OFF;
        }
        if (text.equalsIgnoreCase("env")) {
            a.viaEnvironment();
            return ViaMode.ENV;
        }
        URI uri;
        try {
            uri = new URI(text);
        } catch (java.net.URISyntaxException e) {
            // Neither the input nor e.getMessage(), which repeats it: it may carry a proxy password.
            throw new IllegalArgumentException("not a proxy URI: " + e.getReason()
                    + (e.getIndex() >= 0 ? " at index " + e.getIndex() : ""));
        }
        a.via(uri);
        return ViaMode.PROXY;
    }

    /**
     * Parses {@code tunnel_health_check}: {@code off}, or {@code <path>} followed by optional
     * {@code ,interval=<d>,timeout=<d>,unhealthy=<n>,healthy=<n>} (or {@code path=<path>}, {@code
     * unhealthy_threshold=<n>}, {@code healthy_threshold=<n>}).
     */
    static AgentOptions.HealthCheck parseHealthCheck(String spec) {
        String text = spec.strip();
        if (text.isEmpty()) {
            throw new IllegalArgumentException("health check needs a path (such as /healthz) or off");
        }
        if (text.equalsIgnoreCase("off")) return null;
        String path = null;
        Duration interval = DEFAULT_HEALTH_INTERVAL;
        Duration timeout = DEFAULT_HEALTH_TIMEOUT;
        int unhealthy = DEFAULT_HEALTH_UNHEALTHY;
        int healthy = DEFAULT_HEALTH_HEALTHY;
        for (String part : text.split(",")) {
            String field = part.strip();
            if (field.isEmpty()) continue;
            if (field.startsWith("/")) {
                if (path != null) throw new IllegalArgumentException("health check path set more than once");
                path = field;
                continue;
            }
            int eq = field.indexOf('=');
            if (eq < 0) {
                if (path == null) throw new IllegalArgumentException("a health check path starts with '/': " + field);
                throw new IllegalArgumentException("health check setting needs name=value: " + field);
            }
            String name = field.substring(0, eq).strip().toLowerCase(Locale.ROOT);
            String value = field.substring(eq + 1).strip();
            switch (name) {
                case "path" -> {
                    if (path != null) throw new IllegalArgumentException("health check path set more than once");
                    path = value;
                }
                case "interval" -> interval = parseDuration(name, value);
                case "timeout" -> timeout = parseDuration(name, value);
                case "unhealthy", "unhealthy_threshold" -> unhealthy = integer(value);
                case "healthy", "healthy_threshold" -> healthy = integer(value);
                default -> throw new IllegalArgumentException("unknown health check setting: " + name
                        + " (path, interval, timeout, unhealthy, healthy)");
            }
        }
        if (path == null) {
            throw new IllegalArgumentException("health check needs a path starting with '/'");
        }
        return new AgentOptions.HealthCheck(path, interval, timeout, unhealthy, healthy);
    }

    private static Duration parseDuration(String name, String value) {
        Matcher m = DURATION.matcher(value.strip().toLowerCase(Locale.ROOT));
        if (!m.matches()) {
            throw new IllegalArgumentException("invalid " + name
                    + " (expected a positive duration with unit ms, s, m or h, such as 5s or 500ms): " + value);
        }
        long n;
        try {
            n = Long.parseLong(m.group(1));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("invalid " + name + ": " + value, e);
        }
        Duration d;
        try {
            d = switch (m.group(2)) {
                case "ms" -> Duration.ofMillis(n);
                case "m" -> Duration.ofMinutes(n);
                case "h" -> Duration.ofHours(n);
                default -> Duration.ofSeconds(n);
            };
        } catch (ArithmeticException e) {
            throw new IllegalArgumentException("invalid " + name + ": " + value, e);
        }
        if (!d.isPositive()) throw new IllegalArgumentException(name + " must be positive: " + value);
        return d;
    }

    /**
     * Parses {@code tunnel_backend_access}: {@code <backend>=<access>} rules separated by {@code ;}
     * or white space, where {@code <access>} is {@code public}, {@code authenticated}, or {@code
     * users:<user>[,<user>...]}.
     */
    static Map<String, RelayOptions.Access> parseBackendAccess(String value) {
        Map<String, RelayOptions.Access> rules = new LinkedHashMap<>();
        for (String entry : value.strip().split("[;\\s]+")) {
            if (entry.isEmpty()) continue;
            int eq = entry.indexOf('=');
            if (eq < 0) {
                throw new IllegalArgumentException("expected <backend>=<access>: \"" + entry + "\"");
            }
            String name = backend(entry.substring(0, eq));
            String spec = entry.substring(eq + 1);
            RelayOptions.Access access;
            if (spec.equals("public")) {
                access = RelayOptions.Access.PUBLIC;
            } else if (spec.equals("authenticated")) {
                access = RelayOptions.Access.AUTHENTICATED;
            } else if (spec.startsWith("users:")) {
                String list = spec.substring("users:".length());
                if (list.isEmpty()) {
                    throw new IllegalArgumentException("users: needs at least one user name for backend \"" + name + "\"");
                }
                String[] parts = list.split(",", -1);
                List<String> users = new ArrayList<>(parts.length);
                for (String u : parts) {
                    if (u.isEmpty() || u.isBlank()) {
                        throw new IllegalArgumentException("empty user name in access rule for backend \"" + name + "\"");
                    }
                    users.add(u);
                }
                access = RelayOptions.Access.users(users);
            } else {
                throw new IllegalArgumentException("invalid access rule \"" + spec + "\" for backend \"" + name
                        + "\" (expected public, authenticated, or users:<user>[,<user>...]; separate rules with ';'"
                        + " or spaces)");
            }
            rules.put(name, access);
        }
        return rules;
    }

    /**
     * Parses {@code tunnel_hash_policy}: {@code <backend>=<policy>} entries separated by white
     * space, a backend's policies in the order given, each as a reverse proxy route's {@code
     * hash_policy:} token has it ({@link HashPolicy#parse}).
     */
    static Map<String, List<HashPolicy>> parseHashPolicies(String value) {
        Map<String, List<HashPolicy>> policies = new LinkedHashMap<>();
        for (String entry : value.strip().split("\\s+")) {
            if (entry.isEmpty()) continue;
            int eq = entry.indexOf('=');
            if (eq < 0) throw new IllegalArgumentException("expected <backend>=<policy>: \"" + entry + "\"");
            String name = backend(entry.substring(0, eq));
            policies.computeIfAbsent(name, k -> new ArrayList<>()).add(HashPolicy.parse(entry.substring(eq + 1)));
        }
        return policies;
    }

    /**
     * Parses {@code tunnel_max_tunnels}: entries separated by white space, each {@code <n>}, the
     * tunnels any backend may have, or {@code <backend>=<n>}, those one backend may have; a later
     * entry for the same replaces an earlier.
     *
     * @param perBackend gets the backends' own limits
     * @return the limit for any backend, or null when no entry gives one
     */
    static Integer parseMaxTunnels(String value, Map<String, Integer> perBackend) {
        Integer all = null;
        for (String entry : value.strip().split("\\s+")) {
            if (entry.isEmpty()) continue;
            int eq = entry.indexOf('=');
            if (eq < 0) all = integer(entry);
            else perBackend.put(backend(entry.substring(0, eq)), integer(entry.substring(eq + 1)));
        }
        return all;
    }

    /**
     * Reads a {@code user:password} file for {@link OriginBasicAuthenticator}: one entry per line,
     * blank lines and {@code #} comment lines skipped. Splits on the first {@code :} so passwords
     * may contain {@code :} or {@code #}. Errors name the file and line and never quote passwords.
     */
    static ProxyAuthenticator loadUserAuth(Path file) {
        List<String> lines;
        try {
            lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalArgumentException("cannot read " + file + ": " + e, e);
        }
        Map<String, String> users = new LinkedHashMap<>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank() || line.stripLeading().startsWith("#")) continue;
            int lineNum = i + 1;
            int colon = line.indexOf(':');
            if (colon < 0) {
                throw new IllegalArgumentException(file + " line " + lineNum + ": expected user:password");
            }
            String user = line.substring(0, colon);
            String password = line.substring(colon + 1);
            if (user.isBlank()) {
                throw new IllegalArgumentException(file + " line " + lineNum + ": user name must not be blank");
            }
            if (password.isEmpty()) {
                throw new IllegalArgumentException(file + " line " + lineNum + ": password must not be empty");
            }
            if (users.putIfAbsent(user, password) != null) {
                throw new IllegalArgumentException(file + " line " + lineNum + ": duplicate user");
            }
        }
        if (users.isEmpty()) {
            throw new IllegalArgumentException(file + " has no user:password entries");
        }
        try {
            return OriginBasicAuthenticator.ofUsers(users);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(file + ": " + e.getMessage(), e);
        }
    }

    /**
     * Loads the agent's client certificate and private key from {@code tunnel_client_cert}, {@code
     * tunnel_client_key}, and {@code tunnel_client_key_password}.
     */
    private static void applyClientKeyMaterial(AgentOptions.Builder a, Map<String, String> s, Names names) {
        String cert = s.get("tunnel_client_cert");
        String key = s.get("tunnel_client_key");
        String password = s.get("tunnel_client_key_password");
        if (cert == null) {
            if (key != null) {
                throw new IllegalArgumentException(names.key("tunnel_client_key") + " needs "
                        + names.keyLike("tunnel_client_cert", "tunnel_client_key"));
            }
            if (password != null) {
                throw new IllegalArgumentException(names.key("tunnel_client_key_password") + " needs "
                        + names.keyLike("tunnel_client_cert", "tunnel_client_key_password"));
            }
            return;
        }
        Path certPath = Path.of(cert.strip());
        if (key != null) {
            List<X509Certificate> chain;
            try {
                chain = loadCertificates(certPath, true);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(names.key("tunnel_client_cert") + ": " + e.getMessage(), e);
            }
            Path keyPath = Path.of(key.strip());
            PrivateKey privateKey;
            try {
                privateKey = loadPrivateKey(keyPath, password,
                        names.keyLike("tunnel_client_key_password", "tunnel_client_key"));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(names.key("tunnel_client_key") + ": " + e.getMessage(), e);
            }
            KeyFiles.warnIfExposed(keyPath);
            if (!keyMatchesCertificate(privateKey, chain.getFirst())) {
                throw new IllegalArgumentException(names.key("tunnel_client_key") + ": private key in " + keyPath
                        + " does not match certificate in " + certPath);
            }
            a.clientKeyMaterial(new KeyMaterial(chain, privateKey));
            return;
        }
        // Single file: combined PEM (cert + key) or PKCS#12 / JKS key store.
        byte[] raw;
        try {
            raw = Files.readAllBytes(certPath);
        } catch (IOException e) {
            throw new IllegalArgumentException(names.key("tunnel_client_cert") + ": cannot read " + certPath + ": " + e, e);
        }
        String text = new String(raw, StandardCharsets.ISO_8859_1);
        if (PEM_BOUNDARY.matcher(text).find()) {
            try {
                List<PemBlock> blocks = parsePemBlocks(text, certPath);
                if (!hasPemPrivateKey(blocks)) {
                    throw new IllegalArgumentException(certPath + " has no private key; give "
                            + names.keyLike("tunnel_client_key", "tunnel_client_cert")
                            + " as well, or pass a PKCS#12 or JKS key store");
                }
                List<X509Certificate> chain = parseCertificates(blocks, certPath, true);
                PrivateKey privateKey = parsePrivateKey(blocks, certPath, password,
                        names.keyLike("tunnel_client_key_password", "tunnel_client_cert"));
                if (!keyMatchesCertificate(privateKey, chain.getFirst())) {
                    throw new IllegalArgumentException("private key in " + certPath + " does not match its certificate");
                }
                a.clientKeyMaterial(new KeyMaterial(chain, privateKey));
                KeyFiles.warnIfExposed(certPath);
                return;
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(names.key("tunnel_client_cert") + ": " + e.getMessage(), e);
            }
        }
        char[] pw = password == null ? new char[0] : password.toCharArray();
        try {
            KeyStore store = KeyStore.getInstance(certPath.toFile(), pw);
            a.clientKeyMaterial(KeyMaterial.fromKeyStore(store, null, pw));
            KeyFiles.warnIfExposed(certPath);
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalArgumentException(names.key("tunnel_client_cert") + ": cannot load key store " + certPath
                    + " (for PEM certificates, pass " + names.keyLike("tunnel_client_key", "tunnel_client_cert")
                    + " too): " + e.getMessage(), e);
        }
    }

    private record PemBlock(String label, String body) {}

    /**
     * Splits PEM text into its framed blocks, rejecting truncated, unclosed, mismatched, stray, or
     * malformed {@code BEGIN}/{@code END} banners instead of silently skipping them.
     */
    private static List<PemBlock> parsePemBlocks(String text, Path source) {
        List<PemBlock> blocks = new ArrayList<>();
        Matcher m = PEM_BOUNDARY.matcher(text);
        String openLabel = null;
        int bodyStart = -1;
        while (m.find()) {
            String kind = m.group(1);
            boolean trailingDash = m.end() < text.length() && text.charAt(m.end()) == '-'
                    && !("END".equals(kind) && text.startsWith("-----BEGIN ", m.end()));
            if (kind == null || trailingDash) {
                throw new IllegalArgumentException("malformed PEM banner in " + source);
            }
            String label = m.group(2);
            if ("BEGIN".equals(kind)) {
                if (openLabel != null) {
                    throw new IllegalArgumentException("unclosed PEM block " + openLabel + " in " + source
                            + " before -----BEGIN " + label + "-----");
                }
                openLabel = label;
                bodyStart = m.end();
            } else {
                if (openLabel == null) {
                    throw new IllegalArgumentException("unexpected PEM end banner -----END " + label + "----- in "
                            + source);
                }
                if (!openLabel.equals(label)) {
                    throw new IllegalArgumentException("mismatched PEM end banner in " + source
                            + ": expected -----END " + openLabel + "-----, got -----END " + label + "-----");
                }
                blocks.add(new PemBlock(openLabel, text.substring(bodyStart, m.start())));
                openLabel = null;
                bodyStart = -1;
            }
        }
        if (openLabel != null) {
            throw new IllegalArgumentException("truncated PEM block " + openLabel + " in " + source
                    + " (missing -----END " + openLabel + "-----)");
        }
        return blocks;
    }

    /**
     * A certificate chain and its private key from PEM files. For {@link
     * org.microproxy.tls.CertificateFiles}.
     *
     * @param certificate the chain, its own certificate first
     * @param key the private key, not encrypted; may be the same file
     * @return both
     * @throws IllegalArgumentException if a file cannot be read, or the key does not fit
     */
    public static KeyMaterial pemKeyMaterial(Path certificate, Path key) {
        List<X509Certificate> chain = loadCertificates(certificate, true);
        PrivateKey privateKey = loadPrivateKey(key, null, "one that is not");
        if (!keyMatchesCertificate(privateKey, chain.getFirst())) {
            throw new IllegalArgumentException("private key in " + key + " does not match certificate in " + certificate);
        }
        checkChain(chain, certificate);
        return new KeyMaterial(chain, privateKey);
    }

    /**
     * Checks that each certificate of a chain issued the one before it: with another, clients cannot
     * build a path to the CA they trust.
     *
     * @param chain the chain, end-entity certificate first
     * @param source its file, for the error
     * @throws IllegalArgumentException if one did not
     */
    public static void checkChain(List<X509Certificate> chain, Path source) {
        for (int i = 0; i + 1 < chain.size(); i++) {
            X509Certificate certificate = chain.get(i);
            X509Certificate issuer = chain.get(i + 1);
            boolean issued = certificate.getIssuerX500Principal().equals(issuer.getSubjectX500Principal());
            if (issued) {
                try {
                    certificate.verify(issuer.getPublicKey());
                } catch (GeneralSecurityException e) {
                    issued = false;
                }
            }
            if (!issued) {
                throw new IllegalArgumentException("certificate " + (i + 1) + " in " + source + " was not issued by the one"
                        + " that follows it: a chain is the certificate, then its issuer, then that one's");
            }
        }
    }

    /**
     * Loads one or more X.509 certificates from a PEM or DER file.
     *
     * @param file the file
     * @return its certificates
     * @throws IllegalArgumentException if it cannot be read, or has none
     */
    public static List<X509Certificate> loadCertificates(Path file) {
        return loadCertificates(file, false);
    }

    private static List<X509Certificate> loadCertificates(Path file, boolean allowKeyBlocks) {
        byte[] raw;
        try {
            raw = Files.readAllBytes(file);
        } catch (IOException e) {
            throw new IllegalArgumentException("cannot read " + file + ": " + e, e);
        }
        return parseCertificates(raw, file, allowKeyBlocks);
    }

    private static List<X509Certificate> parseCertificates(byte[] raw, Path source, boolean allowKeyBlocks) {
        if (raw.length == 0) {
            throw new IllegalArgumentException("no X.509 certificates in " + source);
        }
        String text = new String(raw, StandardCharsets.ISO_8859_1);
        if (PEM_BOUNDARY.matcher(text).find()) {
            return parseCertificates(parsePemBlocks(text, source), source, allowKeyBlocks);
        }
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            var parsed = factory.generateCertificates(new ByteArrayInputStream(raw));
            List<X509Certificate> certs = new ArrayList<>(parsed.size());
            for (Certificate c : parsed) {
                if (!(c instanceof X509Certificate x509)) {
                    throw new IllegalArgumentException("not an X.509 certificate in " + source + ": " + c.getType());
                }
                certs.add(x509);
            }
            if (certs.isEmpty()) {
                throw new IllegalArgumentException("no X.509 certificates in " + source);
            }
            return List.copyOf(certs);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("invalid X.509 certificate in " + source + ": " + e.getMessage(), e);
        }
    }

    private static List<X509Certificate> parseCertificates(List<PemBlock> blocks, Path source, boolean allowKeyBlocks) {
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            List<X509Certificate> certs = new ArrayList<>();
            for (PemBlock block : blocks) {
                String label = block.label();
                if (!PEM_CERT_LABELS.contains(label)) {
                    if (allowKeyBlocks && PEM_KEY_LABELS.contains(label)) continue;
                    throw new IllegalArgumentException("unsupported PEM block " + label + " in " + source);
                }
                byte[] der = decodeBase64Strict(block.body(), source);
                Certificate c = factory.generateCertificate(new ByteArrayInputStream(der));
                if (!(c instanceof X509Certificate x509)) {
                    throw new IllegalArgumentException("not an X.509 certificate in " + source + ": " + c.getType());
                }
                certs.add(x509);
            }
            if (certs.isEmpty()) {
                throw new IllegalArgumentException("no X.509 certificates in " + source);
            }
            return List.copyOf(certs);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("invalid X.509 certificate in " + source + ": " + e.getMessage(), e);
        }
    }

    private static boolean hasPemPrivateKey(List<PemBlock> blocks) {
        for (PemBlock block : blocks) {
            switch (block.label()) {
                case "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY" -> {
                    return true;
                }
                default -> {}
            }
        }
        return false;
    }

    /** Loads a PEM (PKCS#8, encrypted PKCS#8, SEC1 EC, PKCS#1 RSA) or DER PKCS#8 private key. */
    private static PrivateKey loadPrivateKey(Path file, String password, String passwordOptionName) {
        byte[] raw;
        try {
            raw = Files.readAllBytes(file);
        } catch (IOException e) {
            throw new IllegalArgumentException("cannot read " + file + ": " + e, e);
        }
        return parsePrivateKey(raw, file, password, passwordOptionName);
    }

    private static PrivateKey parsePrivateKey(byte[] raw, Path source, String password, String passwordOptionName) {
        String text = new String(raw, StandardCharsets.ISO_8859_1);
        if (PEM_BOUNDARY.matcher(text).find()) {
            return parsePrivateKey(parsePemBlocks(text, source), source, password, passwordOptionName);
        }
        return generatePrivateKey(raw, source);
    }

    private static PrivateKey parsePrivateKey(List<PemBlock> blocks, Path source, String password,
            String passwordOptionName) {
        byte[] pkcs8 = null;
        byte[] encrypted = null;
        byte[] sec1 = null;
        byte[] parameters = null;
        byte[] pkcs1Rsa = null;
        if (blocks.stream().filter(b -> b.label().endsWith("PRIVATE KEY")).count() > 1) {
            throw new IllegalArgumentException("several private keys in " + source + ": leave only the certificate's");
        }
        for (PemBlock block : blocks) {
            String label = block.label();
            String body = block.body();
            if (body.contains("Proc-Type:") && body.contains("ENCRYPTED")) {
                throw new IllegalArgumentException("legacy PEM-encrypted private key in " + source
                        + " is not supported; convert to PKCS#8 with: openssl pkcs8 -topk8");
            }
            switch (label) {
                case "PRIVATE KEY" -> pkcs8 = decodeBase64Strict(body, source);
                case "ENCRYPTED PRIVATE KEY" -> encrypted = decodeBase64Strict(body, source);
                case "EC PRIVATE KEY" -> sec1 = decodeBase64Strict(body, source);
                case "EC PARAMETERS" -> parameters = decodeBase64Strict(body, source);
                case "RSA PRIVATE KEY" -> pkcs1Rsa = decodeBase64Strict(body, source);
                default -> {}
            }
        }
        if (pkcs8 == null && encrypted != null) {
            if (password == null) {
                throw new IllegalArgumentException("private key in " + source + " is encrypted; give "
                        + passwordOptionName);
            }
            pkcs8 = decryptPkcs8(encrypted, password.toCharArray(), source);
        } else if (pkcs8 == null && sec1 != null) {
            if (parameters == null) parameters = ecCurveParameters(sec1, source);
            if (parameters == null || parameters.length == 0 || parameters[0] != 0x06) {
                throw new IllegalArgumentException("EC private key in " + source + " has no named-curve parameters");
            }
            byte[] algorithm = der(0x30, concat(EC_OID, parameters));
            pkcs8 = der(0x30, concat(new byte[] {0x02, 0x01, 0x00}, algorithm, der(0x04, sec1)));
        } else if (pkcs8 == null && pkcs1Rsa != null) {
            pkcs8 = der(0x30, concat(new byte[] {0x02, 0x01, 0x00}, RSA_ALG_ID, der(0x04, pkcs1Rsa)));
        }
        if (pkcs8 == null) {
            throw new IllegalArgumentException("no supported private key (PKCS#8, encrypted PKCS#8, SEC1 EC,"
                    + " or PKCS#1 RSA) in " + source);
        }
        return generatePrivateKey(pkcs8, source);
    }

    private static PrivateKey generatePrivateKey(byte[] pkcs8, Path source) {
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(pkcs8);
        for (String algorithm : List.of("EC", "RSA", "Ed25519", "Ed448")) {
            try {
                return KeyFactory.getInstance(algorithm).generatePrivate(spec);
            } catch (GeneralSecurityException ignored) {
                // Try the next supported algorithm; the final error names the source file.
            }
        }
        throw new IllegalArgumentException("unsupported or invalid private key in " + source);
    }

    private static byte[] decryptPkcs8(byte[] der, char[] password, Path source) {
        try {
            EncryptedPrivateKeyInfo info = new EncryptedPrivateKeyInfo(der);
            String alg = info.getAlgName();
            Key pbeKey = SecretKeyFactory.getInstance(alg).generateSecret(new PBEKeySpec(password));
            Cipher cipher = Cipher.getInstance(alg);
            cipher.init(Cipher.DECRYPT_MODE, pbeKey, info.getAlgParameters());
            return info.getKeySpec(cipher).getEncoded();
        } catch (IOException | GeneralSecurityException e) {
            // Never quote the password.
            throw new IllegalArgumentException("cannot decrypt private key in " + source
                    + " (check the password and encryption algorithm)", e);
        }
    }

    private static byte[] decodeBase64Strict(String body, Path source) {
        String compact = body.replaceAll("\\s+", "");
        try {
            return Base64.getDecoder().decode(compact);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("malformed PEM base64 in " + source, e);
        }
    }

    private static byte[] ecCurveParameters(byte[] sec1, Path source) {
        int[] at = {0};
        if (sec1.length == 0 || sec1[at[0]++] != 0x30) {
            throw new IllegalArgumentException("invalid SEC1 EC private key in " + source);
        }
        derLength(sec1, at, source);
        while (at[0] < sec1.length) {
            int tag = sec1[at[0]++] & 0xff;
            int size = derLength(sec1, at, source);
            int end;
            try {
                end = Math.addExact(at[0], size);
            } catch (ArithmeticException e) {
                throw new IllegalArgumentException("invalid SEC1 EC private key in " + source, e);
            }
            if (end > sec1.length) throw new IllegalArgumentException("truncated SEC1 EC private key in " + source);
            if (tag == 0xa0) return Arrays.copyOfRange(sec1, at[0], end);
            at[0] = end;
        }
        return null;
    }

    private static int derLength(byte[] bytes, int[] at, Path source) {
        if (at[0] >= bytes.length) throw new IllegalArgumentException("truncated DER in " + source);
        int len = bytes[at[0]++] & 0xff;
        if (len < 128) return len;
        int count = len & 0x7f;
        if (count == 0 || count > 4 || at[0] + count > bytes.length) {
            throw new IllegalArgumentException("invalid DER length in " + source);
        }
        len = 0;
        for (int i = 0; i < count; i++) {
            try {
                len = Math.addExact(Math.multiplyExact(len, 256), bytes[at[0]++] & 0xff);
            } catch (ArithmeticException e) {
                throw new IllegalArgumentException("invalid DER length in " + source, e);
            }
        }
        return len;
    }

    private static byte[] concat(byte[]... arrays) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] a : arrays) out.writeBytes(a);
        return out.toByteArray();
    }

    private static byte[] der(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        if (content.length < 128) {
            out.write(content.length);
        } else {
            int count = (32 - Integer.numberOfLeadingZeros(content.length) + 7) / 8;
            out.write(0x80 | count);
            for (int shift = (count - 1) * 8; shift >= 0; shift -= 8) out.write(content.length >>> shift);
        }
        out.writeBytes(content);
        return out.toByteArray();
    }

    /**
     * Whether a private key is a certificate's.
     *
     * @param privateKey the key
     * @param certificate the certificate
     * @return whether they belong together
     */
    public static boolean keyMatchesCertificate(PrivateKey privateKey, X509Certificate certificate) {
        PublicKey publicKey = certificate.getPublicKey();
        if (publicKey instanceof RSAPublicKey pub && privateKey instanceof RSAPrivateKey priv) {
            return pub.getModulus().equals(priv.getModulus());
        }
        String sigAlg = switch (publicKey.getAlgorithm()) {
            case "EC" -> "SHA256withECDSA";
            case "EdDSA", "Ed25519", "Ed448" -> "EdDSA";
            case "RSA" -> "SHA256withRSA";
            default -> null;
        };
        if (sigAlg == null) return true;
        try {
            byte[] probe = "microproxy-key-check".getBytes(StandardCharsets.US_ASCII);
            Signature signer = Signature.getInstance(sigAlg);
            signer.initSign(privateKey);
            signer.update(probe);
            byte[] sig = signer.sign();
            Signature verifier = Signature.getInstance(sigAlg);
            verifier.initVerify(publicKey);
            verifier.update(probe);
            return verifier.verify(sig);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** The relay URIs of an {@code agent:} mode: comma-separated, blanks dropped. */
    static List<URI> relays(String uris) {
        List<URI> relays = new ArrayList<>();
        for (String uri : uris.split(",")) {
            if (uri.isBlank()) continue;
            relays.add(ProxyUtils.configuredUri("the relay's URI", uri.strip()));
        }
        if (relays.isEmpty()) throw new IllegalArgumentException("an agent needs at least one relay URI, such as"
                + " agent:https://relay.example.com");
        return relays;
    }

    /**
     * A token read from the first line of {@code file} for each tunnel the agent opens, so the
     * file can change without a restart; read once now, so that a missing or empty file fails at
     * startup.
     */
    static Supplier<String> fileToken(Path file) {
        Supplier<String> token = () -> {
            String line;
            try (var lines = Files.lines(file)) {
                line = lines.findFirst().orElse("").strip();
            } catch (IOException | UncheckedIOException e) {
                throw new UncheckedIOException("cannot read the tunnel token file " + file,
                        e instanceof IOException io ? io : ((UncheckedIOException) e).getCause());
            }
            if (line.isEmpty()) throw new IllegalArgumentException("the tunnel token file " + file + " is empty");
            return checkToken(line, "the first line of " + file);
        };
        try {
            token.get();
        } catch (UncheckedIOException e) {
            throw new IllegalArgumentException(e.getMessage() + ": " + e.getCause(), e);
        }
        return token;
    }

    /**
     * Checks that a token is a bearer token, as the relay's token file takes, which also keeps
     * line breaks out of the {@code Authorization} field. The message never quotes the token.
     */
    static String checkToken(String token, String what) {
        if (token.isEmpty()) throw new IllegalArgumentException(what + " is empty");
        if (!B64TOKEN.matcher(token).matches()) {
            throw new IllegalArgumentException(what + " is not a bearer token (RFC 6750: letters, digits and -._~+/,"
                    + " then any = padding)");
        }
        return token;
    }

    private static String backend(String value) {
        String name = value.strip();
        if (!TunnelPrincipal.isValidBackend(name)) {
            throw new IllegalArgumentException("\"" + name + "\" is not a backend name (" + BACKEND_RULE + ")");
        }
        return name;
    }

    private static Set<String> backends(String value) {
        Set<String> names = new LinkedHashSet<>();
        for (String part : value.strip().split("[,\\s]+")) {
            if (!part.isEmpty()) names.add(backend(part));
        }
        return names;
    }

    private static String agentBackend(String value) {
        String name = value.strip();
        if (!TunnelHandshake.isBackendName(name)) {
            throw new IllegalArgumentException("\"" + name + "\" is not an agent's backend name (" + AGENT_BACKEND_RULE
                    + ")");
        }
        return name;
    }

    private static int integer(String value) {
        try {
            return Integer.parseInt(value.strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("not a number: " + value.strip(), e);
        }
    }

    /**
     * The TCP ports of an agent ({@code tunnel_tcp_ports}): numbers separated by commas or blanks;
     * empty for none.
     */
    static Set<Integer> ports(String value) {
        Set<Integer> ports = new LinkedHashSet<>();
        for (String port : value.strip().split("[,\\s]+")) {
            if (port.isEmpty()) continue;
            int p = integer(port);
            if (p < 1 || p > 65535) throw new IllegalArgumentException("a TCP port must be 1 to 65535: " + p);
            ports.add(p);
        }
        return ports;
    }

    /** A boolean setting, as properties files write them: {@code true}, {@code on} or {@code 1}. */
    private static boolean bool(String value) {
        String v = value.strip();
        return v.equalsIgnoreCase("true") || v.equalsIgnoreCase("on") || v.equals("1");
    }

    /** Applies {@code key}'s value if it is set, naming the key in the errors it causes. */
    private static void set(Map<String, String> settings, String key, Names names, Function<String, ?> apply) {
        String value = settings.get(key);
        if (value == null) return;
        try {
            apply.apply(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(names.key(key) + ": " + e.getMessage(), e);
        }
    }

    /**
     * How settings are named in messages: as flags, for those given on the command line ({@code
     * flags}, and the mode if {@code modeFlag}), or as properties.
     */
    private record Names(Set<String> flags, boolean modeFlag) {
        String key(String key) {
            return name(key, flags.contains(key));
        }

        /** {@code key} named as the mode is: what to give with that mode. */
        String keyLikeMode(String key) {
            return name(key, modeFlag);
        }

        /** {@code key} named as {@code other} is: a companion flag or property. */
        String keyLike(String key, String other) {
            return name(key, flags.contains(other));
        }

        String mode(String mode) {
            return mode(mode, modeFlag);
        }

        /** A mode named as {@code key} is: what to give with that key. */
        String modeLike(String key, String mode) {
            return mode(mode, flags.contains(key));
        }

        private static String name(String key, boolean flag) {
            return flag ? "--" + key.replace('_', '-') : key;
        }

        private static String mode(String mode, boolean flag) {
            return flag ? "--mode " + mode : "mode=" + mode;
        }
    }
}

package org.microproxy.impl;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.microproxy.AgentOptions;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.RelayOptions;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TunnelPrincipal;
import org.microproxy.TunnelTokens;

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
    static final List<String> RELAY_KEYS = List.of("tunnel_port", "tunnel_path", "tunnel_tokens", "tunnel_default_backend",
            "tunnel_routes", "tunnel_same_listener");
    /** The keys only an agent takes. */
    static final List<String> AGENT_KEYS = List.of("tunnel_backend", "tunnel_to", "tunnel_connections", "tunnel_token",
            "tunnel_token_file", "tunnel_token_env", "tunnel_forward_user", "tunnel_strip_authorization",
            "tunnel_tcp_ports");
    /** The keys both take. */
    static final List<String> SHARED_KEYS = List.of("tunnel_allow_plaintext");
    /** The keys that give an agent's token: at most one in each source. */
    private static final List<String> TOKEN_KEYS = List.of("tunnel_token", "tunnel_token_file", "tunnel_token_env");

    /** RFC 6750 section 2.1, {@code b64token}: what a relay's {@link TunnelTokens} accepts. */
    private static final Pattern B64TOKEN = Pattern.compile("[A-Za-z0-9\\-._~+/]+=*");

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
         * @return a bootstrap with the file's other settings
         * @throws IOException if the file cannot be read
         */
        public HttpProxyServerBootstrap load(Path config) throws IOException {
            return DefaultHttpProxyServerBootstrap.fromProperties(config, (m, s) -> {
                fileMode = m;
                file.putAll(s);
            });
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
        set(s, "tunnel_tokens", names, v -> {
            Path file = Path.of(v.strip());
            try {
                return r.authenticator(TunnelTokens.fromFile(file));
            } catch (IOException e) {
                throw new IllegalArgumentException("cannot read " + file + ": " + e, e);
            }
        });
        set(s, "tunnel_default_backend", names, v -> r.defaultBackend(backend(v)));
        set(s, "tunnel_routes", names, v -> r.routes(RelayOptions.Route.parseAll(v)));
        set(s, "tunnel_same_listener", names, v -> r.sameListener(bool(v)));
        set(s, "tunnel_allow_plaintext", names, v -> r.allowPlaintextForTests(bool(v)));
        if (base == null && !s.containsKey("tunnel_tokens")) {
            throw new IllegalArgumentException(names.mode("relay") + " needs " + names.keyLikeMode("tunnel_tokens")
                    + ", a file of the agents' backend=token entries");
        }
        return r.build();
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
        set(s, "tunnel_allow_plaintext", names, v -> a.allowPlaintextForTests(bool(v)));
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

    /** The relay URIs of an {@code agent:} mode: comma-separated, blanks dropped. */
    static List<URI> relays(String uris) {
        List<URI> relays = new ArrayList<>();
        for (String uri : uris.split(",")) {
            if (uri.isBlank()) continue;
            try {
                relays.add(new URI(uri.strip()));
            } catch (java.net.URISyntaxException e) {
                throw new IllegalArgumentException("not a relay URI: " + e.getMessage(), e);
            }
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
    static java.util.Set<Integer> ports(String value) {
        java.util.Set<Integer> ports = new java.util.LinkedHashSet<>();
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

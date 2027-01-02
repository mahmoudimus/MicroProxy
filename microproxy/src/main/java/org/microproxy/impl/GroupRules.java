package org.microproxy.impl;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Collection;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import org.microproxy.DestinationPolicy;
import org.microproxy.Group;
import org.microproxy.GroupDirection;
import org.microproxy.Groups;
import org.microproxy.OverloadManager;
import org.microproxy.ProtocolPolicy;
import org.microproxy.tls.CertificateFiles;
import org.microproxy.tls.KeyStoreSslContextSource;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * What a proxy with {@linkplain org.microproxy.Group groups} may be set to. Every other setting could show one group
 * what another does, or was not looked at for that: a setting is refused unless it is listed here, so one that is added
 * to the proxy later is too, until somebody has decided about it.
 *
 * <p>The settings themselves are judged ({@link #check}) wherever they come from: flags, a file, a program, a clone or a
 * reload. Flags and keys are judged by their names as well, before anything is made of them, so that an error says what
 * was written, and one without effect on a setting is refused too.
 *
 * <p>Public for {@link org.microproxy.Launcher}; not an API.
 */
public final class GroupRules {

    private GroupRules() {}

    /** The first Java that groups run on. */
    static final int JAVA = 25;

    /** Which Java this is taken for, with {@link Tls#TEST_HOOKS}; 0 for what it is. */
    static volatile int javaForTests;

    /** The settings that may have any value, or one that {@link #right} takes. */
    static final Set<String> ALLOWED = Set.of("name", "requestedAddress", "port", "listenerGiven", "allowLocalOnly",
            "sslContextSource", "groups", "groupDirection", "idleConnectionTimeout", "connectTimeoutMs", "happyEyeballs",
            "happyEyeballsDelay", "socketBuffers", "tlsHandshakeTimeout", "destinationPolicy", "localAddress",
            "maxInitialLineLength", "maxHeaderSize", "maxHeaderSizeSet", "maxChunkSize", "proxyAlias", "protectedHeaders",
            "strippedRequestHeaders", "normalizePath", "mergeSlashes", "pathWithEscapedSlashesAction", "keepHostHeader",
            "tlsProtocols", "http2", "http2Upstream", "http3", "allProtocolsPolicy", "http1Policy", "http2Policy", "http3Policy",
            "drainTime", "drainStrategy", "reloadMaxLoginChecks", "reloadLoginTimeout", "maxHeldBodyBytes",
            "globalDownstreamMaxConnections", "maxConnectionsPerClient", "sharedDownstreamLimits", "sharedAgentLimits",
            // (As the limit that is there without it, it is one for all groups together. A clone has the last two.)
            "fitMemoryLimit", "cloned", "clonedFit",
            "upstreamMaxRequestsPerConnection", "upstreamMaxConnectionDuration", "upstreamDrainTimeout",
            "maxWebSocketFrameBufferSize", "maxWebSocketMessageSize", "overloadManager", "commandLineOptions", "fileWithoutGroups");

    /** Those of them that say something about the groups' own servers only: as they are by default, where the clients name the servers. */
    static final Set<String> INBOUND_ONLY = Set.of("keepHostHeader");

    /**
     * The settings that must be as they are by default. One that is in neither set is refused whatever its value: these
     * are here for a test to tell a decision from an oversight.
     */
    static final Set<String> DEFAULT_ONLY = Set.of("allowOpenProxy", "authenticateSslClients", "proxyAuthenticator",
            "chainProxyManager", "mitmManager", "filtersSource", "httpCache", "requestMirror", "stats", "tracer", "failureResponder",
            "transparent", "transparentTlsPort", "transparentQuicPort", "ignoreHosts", "tcpHosts", "quicHosts", "allowHosts",
            "reverseProxy", "reverseRoutes", "jwtProviders", "jwtBypassCorsPreflight", "socksServer", "socksDetection", "relay",
            "agent", "tunnelServiceForTests", "serverSocketsForTests", "littleProxyCompatibility", "serverResolver",
            "socketMemoryForTests", "descriptorsForTests", "clusterLookup", "activityTrackers", "readThrottleBytesPerSecond", "writeThrottleBytesPerSecond",
            "allowRequestToOriginServer", "tlsOrigination", "allowTrace", "requestDecompression", "proxyProtocolMode",
            "proxyProtocolTrustedSources", "trustedProxies", "sharedClientAddresses", "trustedProxyHeader", "forwardedHeaders",
            "forwardedHost", "sendProxyProtocol", "allowChunkedLength", "halfClosedClients", "sharedServerConnectionPool",
            "serverConnectionPoolType", "maxConnectionsPerHost", "maxConnections", "circuitBreakers", "circuitBreakersGiven",
            "retryPolicy", "outlierDetection", "poolIdleTimeout", "poolSharedMitmConnections", "poolPerRequestInMitm",
            "chainedProxyBackoff", "chainedProxyHealthCheck", "healthCheckedProxies", "altSvcH3Stripping", "http2Cleartext", "http2CleartextOnly", "http2Options", "http3Upstream",
            "http3UpstreamHosts", "http3Options", "connectUdp", "frameInterceptor", "hookFailureModeAllow", "scriptCallObserver",
            "tcpInterceptor", "udpInterceptor", "quicInterceptor", "quicFraming", "healthCheckPath", "healthCheckPassThrough",
            "adminAddress", "adminToken", "adminInsecure", "statsAddress", "statsPaths", "readinessCheck", "logQueryValues");

    /** The fields of a protocol policy that may be set: limits of time and size, which are each connection's own. */
    private static final Set<String> POLICY = Set.of("request_head_timeout", "max_requests_per_connection",
            "max_connection_duration", "drain_timeout", "request_timeout", "stream_idle_timeout", "max_stream_duration",
            "max_headers_count", "max_request_headers_kb", "headers_with_underscores_action");

    /** The overload actions and timers that may be set: all connections alike, whosever they are. */
    static final Set<String> OVERLOAD_ACTIONS = Set.of("reduce_timeouts", "disable_http_keepalive", "stop_accepting_requests",
            "stop_accepting_connections", "reject_incoming_connections");
    static final Set<String> OVERLOAD_TIMERS = Set.of("idle_connection", "request_head", "stream_idle");

    /** What the settings are made of that are allowed as a whole. One that gets another part is refused until that is here. */
    private static final Map<Class<?>, Set<String>> PARTS = Map.of(
            SocketBuffers.class, Set.of("clientReceive", "clientSend", "given", "upstreamReceive", "upstreamSend"),
            DestinationPolicy.class, Set.of("cidrs", "connectIpLiterals", "connectPorts", "connectUdpPorts", "denyCidrs", "denyHosts",
                    "hosts", "permitAll"),
            OverloadManager.class, Set.of("actions", "connections", "customMonitors", "failReadiness", "heap", "heapMaxBytes",
                    "heapMaxFraction", "maxActiveRequests", "refreshInterval", "timerMinimums"),
            CertificateFiles.class, Set.of("clientCa", "failure", "failures", "lastCheck", "lock", "read", "requireSniMatch", "sources",
                    "state", "warned"));

    /** The arguments that start with a hyphen and go with groups: the configuration file has the rest. */
    static final Set<String> FLAGS = Set.of("--config", "--config-watch", "--port", "--address", "--server", "--name", "--help", "-h");

    /** The keys of a configuration file that go with groups. */
    static final Set<String> KEYS = keys();

    private static Set<String> keys() {
        Set<String> keys = new TreeSet<>(Set.of("groups", "groups_direction", "name", "port", "address", "allow_local_only",
                "keep_host_header", "normalize_path", "merge_slashes", "path_with_escaped_slashes_action",
                "idle_connection_timeout", "connect_timeout", "happy_eyeballs", "happy_eyeballs_delay",
                "socket_client_receive_buffer", "socket_client_send_buffer", "socket_upstream_receive_buffer",
                "socket_upstream_send_buffer", "tls_protocols", "tls_handshake_timeout", "global_downstream_max_connections",
                "fit_memory_limit",
                "max_held_body_bytes", "max_connections_per_client", "max_initial_line_length", "max_header_size",
                "max_chunk_size", "nic", "proxy_alias", "protected_headers", "reload_max_login_checks", "reload_login_timeout",
                "strip_tracing_headers", "strip_request_headers", "deny_destination", "connect_port",
                "connect_any_port", "connect_ip_literals", "drain_time", "drain_strategy",
                "upstream_max_requests_per_connection", "upstream_max_connection_duration", "upstream_drain_timeout", "http2",
                "http2_upstream", "http3", "listener_cert", "listener_key", "listener_keystore", "listener_keystore_password",
                "listener_require_sni_match"));
        keys.addAll(Set.of("overload.heap_max", "overload.connections", "overload.max_active_requests",
                "overload.refresh_interval", "overload.fail_readiness"));
        for (String action : OVERLOAD_ACTIONS) keys.add("overload.action." + action);
        for (String timer : OVERLOAD_TIMERS) keys.add("overload.timer_minimum." + timer);
        for (String field : POLICY) {
            keys.add(field);
            for (String scope : new String[] {"", "http1.", "http2.", "http3."}) keys.add("policy." + scope + field);
        }
        return java.util.Collections.unmodifiableSet(keys);
    }

    private static final String WHY = ": only settings known to keep groups apart go with them (docs/guides/groups.md)";

    /**
     * Refuses a command line that does not go with the groups of its configuration file, before anything is made of it. What
     * starts with a hyphen has to be on a short list, also where it is the value of another: that is for the parser to tell.
     *
     * @param args the command line
     * @param usage the launcher's help, which has all options
     * @param keys the configuration file's
     * @return whether it has groups; nothing is refused if it has none
     * @throws IllegalArgumentException if there are such, by name if it is an option's
     */
    public static boolean checkArguments(java.util.List<String> args, String usage, Set<String> keys) {
        if (!hasGroups(keys)) return false;
        checkJava();
        Set<String> options = Set.copyOf(java.util.Arrays.asList(usage.split("[\\s,]+")));
        for (int i = 0; i < args.size(); i++) {
            String arg = args.get(i);
            if (!arg.startsWith("-") || FLAGS.contains(arg)) continue;
            throw new IllegalArgumentException("groups do not go with " + (options.contains(arg) ? arg : "argument " + (i + 1))
                    + " on the command line: what is not " + String.join(", ", new TreeSet<>(FLAGS)) + " has to be in the file");
        }
        return true;
    }

    /** Run once a configuration file is read, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable configurationRead;

    /**
     * Reads a configuration file. One with groups is refused if others than the operator could change it, and is the one
     * that was judged: it is looked at before and after.
     *
     * @param file the file
     * @param empty makes what takes its keys
     * @param looks takes what the file was like, for {@link ConfigReloader}
     * @return its settings
     * @throws IOException if it cannot be read
     * @throws IllegalArgumentException if it has groups and is refused
     */
    public static Properties read(Path file, java.util.function.Supplier<? extends Properties> empty, Map<Path, Object> looks)
            throws IOException {
        for (int i = 0; i < 3; i++) {
            // (The one that was judged; without groups it may be no file at all, but a pipe.)
            ConfigReloader.Content content = ConfigReloader.content(file, true);
            Object look = content.look();
            Properties p = empty.get();
            p.load(new java.io.StringReader(ConfigReloader.text(content.bytes())));
            Runnable hook = configurationRead;
            if (Tls.TEST_HOOKS && hook != null) hook.run();
            boolean groups = hasGroups(p.stringPropertyNames());
            looks.put(file.toAbsolutePath(), groups ? look : ConfigReloader.unguarded(look));
            if (!groups) return p;
            checkJava();
            if (!look.equals(ConfigReloader.guarded(file, new java.util.HashSet<>()))) {
                java.util.concurrent.locks.LockSupport.parkNanos(100_000_000);
                continue;
            }
            String problem = ConfigReloader.problem(look);
            if (problem != null) throw new IllegalArgumentException("the configuration file, which has groups: " + problem);
            return p;
        }
        throw new IllegalArgumentException("the configuration file, which has groups, changes as it is read: try again once it is written");
    }

    private static boolean hasGroups(Set<String> keys) {
        return keys.contains("groups") || keys.contains("groups_direction");
    }

    /** {@return the keys that do not go with groups, and those that nobody knows, which are left alone without groups, in
     * words; null for none} */
    static String refusedKeys(Collection<String> given) {
        Set<String> not = new TreeSet<>(given);
        not.removeAll(KEYS);
        return not.isEmpty() ? null : "groups do not go with " + GroupNames.shown(not) + WHY;
    }

    /**
     * Has {@code b} serve the groups that {@code p} names.
     *
     * @param b the settings
     * @param p all properties they are made from
     * @return whether it names any
     * @throws IllegalArgumentException if they are not valid, or another key does not go with them
     */
    static boolean apply(DefaultHttpProxyServerBootstrap b, Properties p) {
        if (!p.containsKey("groups") && !p.containsKey("groups_direction")) return false;
        checkJava();
        String not = refusedKeys(p.stringPropertyNames());
        if (not != null) throw new IllegalArgumentException(not);
        String file = p.getProperty("groups");
        String direction = p.getProperty("groups_direction");
        if (file == null) throw new IllegalArgumentException("groups_direction needs groups");
        if (direction == null) throw new IllegalArgumentException("groups needs groups_direction: inbound or outbound");
        try {
            b.groupDirection = GroupDirection.parse(direction);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("groups_direction: " + e.getMessage(), e);
        }
        try {
            b.groups = Groups.fromFiles(Path.of(file.strip()));
        } catch (java.nio.file.InvalidPathException e) {
            throw new IllegalArgumentException("groups: this is not a path");
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("groups: " + e.getMessage());
        }
        return true;
    }

    private static void checkJava() {
        int java = Tls.TEST_HOOKS && javaForTests != 0 ? javaForTests : Runtime.version().feature();
        if (java < JAVA) {
            throw new IllegalStateException("groups (withGroups, groups) need Java " + JAVA + " or later to run, and this is"
                    + " Java " + java + "; everything else runs on it");
        }
    }

    /**
     * Refuses a proxy with groups whose other settings do not go with them. A proxy without groups is none of its business.
     *
     * @param b the settings
     * @throws IllegalStateException if they are refused, saying which and no value
     */
    public static void check(DefaultHttpProxyServerBootstrap b) {
        if (b.groups == null) return;
        checkJava();
        Set<String> not = Tls.TEST_HOOKS && anySettingsForTests ? Set.of() : refused(b);
        if (!not.isEmpty()) {
            throw new IllegalStateException("groups (withGroups, groups) do not go with these settings as they are: "
                    + String.join(", ", not) + WHY);
        }
        if (b.sslContextSource == null) {
            throw new IllegalStateException("groups (withGroups, groups) need a TLS listener: add a certificate"
                    + " (withSslContextSource, listener_cert and listener_key)");
        }
        Group with = b.groupDirection == GroupDirection.OUTBOUND && b.groups instanceof GroupTable t ? t.withDestinationsOfLogins() : null;
        if (with != null) {
            throw new IllegalStateException("a login of the group " + with + " has upstream destinations of its own (upstream=, ports=), which do not go"
                    + " with the direction outbound: what the users of a group may reach is the same for all (destinations)");
        }
    }

    /** Has other settings go with groups, with {@link Tls#TEST_HOOKS}: what keeps groups apart must do so whatever they are. */
    static volatile boolean anySettingsForTests;

    /** The settings of {@code b} that do not go with groups. */
    static Set<String> refused(DefaultHttpProxyServerBootstrap b) {
        return refused(b, LiveFields.names());
    }

    /** @param names the settings there are (another list in tests) */
    static Set<String> refused(DefaultHttpProxyServerBootstrap b, Collection<String> names) {
        DefaultHttpProxyServerBootstrap untouched = new DefaultHttpProxyServerBootstrap();
        Set<String> not = new TreeSet<>();
        for (String name : names) {
            boolean inbound = !INBOUND_ONLY.contains(name) || b.groupDirection != GroupDirection.OUTBOUND
                    || same(name, LiveFields.value(name, b), LiveFields.value(name, untouched));
            boolean goes = ALLOWED.contains(name) ? inbound && right(name, b)
                    : DEFAULT_ONLY.contains(name) && same(name, LiveFields.value(name, b), LiveFields.value(name, untouched));
            if (!goes) not.add(name);
        }
        return not;
    }

    private static boolean same(String name, Object value, Object byDefault) {
        return switch (name) {
            // (Made anew for each proxy, and equal to none.)
            case "filtersSource", "serverResolver" -> value != null && value.getClass() == byDefault.getClass();
            // (Equal is what our own classes and the JDK's say is. Another's may say so of itself, and is not used as the default is.)
            default -> value == byDefault || value != null && byDefault != null
                    && (value.getClass() == byDefault.getClass() || value.getClass().getClassLoader() == null) && value.equals(byDefault);
        };
    }

    /** Whether an allowed setting has a value that is. */
    private static boolean right(String name, DefaultHttpProxyServerBootstrap b) {
        return switch (name) {
            case "allProtocolsPolicy" -> right(b.allProtocolsPolicy.build());
            case "http1Policy" -> right(b.http1Policy.build());
            case "http2Policy" -> right(b.http2Policy.build());
            case "http3Policy" -> right(b.http3Policy.build());
            case "destinationPolicy" -> right(b.destinationPolicy);
            // (0 is no limit: who has no group yet, and may be anybody, could hold all places then, for as long as they like.)
            case "tlsHandshakeTimeout" -> !b.tlsHandshakeTimeout.isZero();
            case "globalDownstreamMaxConnections" -> b.globalDownstreamMaxConnections != 0;
            case "maxConnectionsPerClient" -> b.maxConnectionsPerClient != 0;
            case "overloadManager" -> b.overloadManager == null || right(b.overloadManager, OVERLOAD_ACTIONS, OVERLOAD_TIMERS);
            case "socketBuffers" -> b.socketBuffers.getClass() == SocketBuffers.class && known(b.socketBuffers);
            // (One of a program's own may ask for client certificates, or answer by who asks. None is said more clearly.)
            case "sslContextSource" -> b.sslContextSource == null || b.sslContextSource.getClass() == KeyStoreSslContextSource.class
                    || b.sslContextSource.getClass() == SelfSignedSslContextSource.class
                    || b.sslContextSource instanceof CertificateFiles files && files.getClass() == CertificateFiles.class
                            && !files.requiresClientCertificate() && known(files);
            default -> true;
        };
    }

    /** Whether a value has the parts that were looked at, and no other. */
    static boolean known(Object value) {
        Set<String> parts = PARTS.get(value.getClass()); // (null for a class made from one of them)
        return parts != null && parts.equals(parts(value.getClass()));
    }

    static Set<String> parts(Class<?> of) {
        Set<String> names = new TreeSet<>();
        for (java.lang.reflect.Field f : of.getDeclaredFields()) {
            if (!java.lang.reflect.Modifier.isStatic(f.getModifiers()) && !f.isSynthetic()) names.add(f.getName());
        }
        return names;
    }

    /**
     * Whether a policy has only what is allowed: made again of that, it is the same. An allowance is not: it would open an
     * internal server to every group. (The operator writes a server's addresses next to its name instead.)
     */
    private static boolean right(DestinationPolicy p) {
        if (p == null || !known(p)) return false;
        DestinationPolicy.Builder b = DestinationPolicy.builder().connectIpLiterals(p.connectsToIpLiterals())
                .deny(p.deniedCidrs().toArray(String[]::new)).denyHost(p.deniedHosts().toArray(String[]::new));
        if (!p.connectPorts().equals(DestinationPolicy.builder().build().connectPorts())) {
            if (p.connectPorts().equals(java.util.List.of("*"))) b.connectAnyPort(true);
            else p.connectPorts().forEach(b::connectPorts);
        }
        // (What it says of UDP is not among that.)
        DestinationPolicy again = b.build();
        return again.connectUdpPorts().equals(p.connectUdpPorts()) && again.allowedCidrs().equals(p.allowedCidrs())
                && again.allowedHosts().equals(p.allowedHosts()) && !p.permitsAll();
    }

    /** Whether an overload manager has only these actions and timers, and no monitor of a program's own. */
    static boolean right(OverloadManager o, Set<String> actions, Set<String> timers) {
        OverloadManager byDefault = OverloadManager.builder().build();
        return known(o) && o.customMonitors().isEmpty() && o.actions().keySet().stream().allMatch(a -> actions.contains(a.shortName()))
                && o.timerMinimums().entrySet().stream().allMatch(t -> timers.contains(t.getKey().shortName())
                        || t.getValue().equals(byDefault.timerMinimum(t.getKey())));
    }

    /** Whether a policy has only what is allowed: made again of that, it is the same. A field added later makes it another. */
    private static boolean right(ProtocolPolicy p) {
        ProtocolPolicy.Builder b = ProtocolPolicy.builder();
        p.requestHeadTimeout().ifPresent(b::requestHeadTimeout);
        p.maxRequestsPerConnection().ifPresent(b::maxRequestsPerConnection);
        p.maxConnectionDuration().ifPresent(b::maxConnectionDuration);
        p.drainTimeout().ifPresent(b::drainTimeout);
        p.requestTimeout().ifPresent(b::requestTimeout);
        p.streamIdleTimeout().ifPresent(b::streamIdleTimeout);
        p.maxStreamDuration().ifPresent(b::maxStreamDuration);
        p.maxHeadersCount().ifPresent(b::maxHeadersCount);
        p.maxRequestHeadersKb().ifPresent(b::maxRequestHeadersKb);
        p.headersWithUnderscoresAction().ifPresent(b::headersWithUnderscoresAction);
        return b.build().equals(p);
    }
}

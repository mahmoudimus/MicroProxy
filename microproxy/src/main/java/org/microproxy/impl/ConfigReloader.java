package org.microproxy.impl;

import java.io.IOException;
import java.io.StringReader;
import java.lang.System.Logger.Level;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;

/**
 * Reads the file of {@code --config} again while the proxy runs, and has the proxy take what changed ({@link
 * HttpProxyServer#reload}): all of it, or nothing. The flags the proxy was started with win over the file as they did
 * then. What only a restart can change is refused, by its key; no value is ever said, in an answer or in the log.
 *
 * <p>One reload runs at a time. Requests for another that come meanwhile are one: it begins once the first is over,
 * and so sees all that led to them.
 */
public final class ConfigReloader implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(ConfigReloader.class.getName());

    /** The largest file that is read. */
    static final int MAX_BYTES = 1 << 20;
    /** How many times a file that changes as it is read is read again. */
    private static final int READS = 3;
    /** The most changed keys that are looked at one by one for whether they have an effect. */
    private static final int MAX_LOOKED_AT = 100;

    /** The keys whose settings can change, by {@link LiveFields}; those that end in a dot, with all that follow. */
    static final Set<String> LIVE_KEYS = Set.of("idle_connection_timeout", "connect_timeout", "request_head_timeout",
            "max_requests_per_connection", "max_connection_duration", "drain_timeout", "request_timeout", "stream_idle_timeout",
            "max_stream_duration", "max_headers_count", "max_request_headers_kb", "headers_with_underscores_action",
            "tls_retry_without_sni", "policy.", "max_initial_line_length", "max_header_size", "max_chunk_size",
            "protected_headers", "allow_trace", "trusted_proxies", "trusted_proxy_header", "proxy_auth_file",
            "reload_max_login_checks", "reload_login_timeout", "allow_chunked_length", "throttle_read_bytes_per_second",
            "throttle_write_bytes_per_second", "circuit_breakers", "circuit_breakers.", "circuit_breakers_proxy.",
            "circuit_breakers_cluster.", "retry_on", "num_retries", "per_try_timeout", "retriable_status_codes",
            "retry_backoff", "retry_non_idempotent", "retry_max_replay_bytes", "retry_budget", "upstream_proxy",
            "upstream_https_proxy", "no_proxy", "use_env_proxy", "upstream_fallback_to_direct", "strip_tracing_headers",
            "strip_request_headers", "normalize_path", "merge_slashes", "path_with_escaped_slashes_action", "allow_internal",
            "allow_all_destinations", "deny_destination", "connect_port", "connect_any_port", "connect_udp_port",
            "connect_udp_any_port", "connect_ip_literals", "reverse_cluster.", "reverse_route.", "jwt_provider.",
            "jwt_bypass_cors_preflight", "forwarded_headers", "forwarded_host");

    /** Keys that need a restart, and say what others mean. */
    private static final Set<String> CONTEXT = Set.of("mode", "littleproxy_compatibility");

    /** The other keys there are, which need a restart; those that end in a dot or an underscore, with all that follow. */
    static final Set<String> RESTART_KEYS = Set.of("access_log", "access_log_filter", "access_log_format", "access_log_json",
            "activity_log_format", "address", "admin_address", "admin_insecure", "admin_port", "admin_token",
            "allow_hosts", "allow_local_only", "allow_open_proxy", "allow_proxy_protocol",
            "allow_requests_to_origin_server", "cache_", "chained_proxy_backoff_budget_ms",
            "chained_proxy_backoff_initial_ms", "chained_proxy_backoff_jitter", "chained_proxy_backoff_max_ms",
            "compress_responses", "compress_responses_codings", "compress_responses_min_length",
            "decompress_requests", "decompress_requests_", "dnssec", "dnssec_resolver", "drain_strategy",
            "drain_time", "ext_authz", "ext_authz_", "fault_abort", "fault_delay", "fault_header_control",
            "global_downstream_max_connections", "half_closed_clients", "happy_eyeballs", "happy_eyeballs_delay",
            "health_check_pass_through", "health_check_path", "hook_failure_mode_allow", "http2", "http2_",
            "http3", "http3_", "ignore_hosts", "keep_host_header", "listener_cert", "listener_client_ca",
            "listener_key", "listener_keystore", "listener_keystore_password", "listener_require_sni_match",
            "local_rate_limit", "local_rate_limit_shadow", "log_http", "log_http_format", "log_http_view",
            "log_query_values", "masque", "masque_", "max_concurrent_per_client", "max_connections_per_client",
            "max_connections_per_host", "max_held_body_bytes", "max_total_connections", "metrics", "mirror", "name",
            "nic", "offline", "originate_tls", "outlier_detection", "overload.", "pool_idle_timeout",
            "pool_per_request_in_mitm", "pool_shared_mitm_connections", "port", "proto_descriptors", "proxy_alias",
            "proxy_protocol_trusted_sources", "qlog_", "quic_congestion", "quic_framing",
            "quic_hosts", "quic_max_message_size", "quic_message_error_code", "quic_without_proxy_protocol",
            "send_proxy_protocol", "server_connection_pool_type", "shared_client_addresses",
            "socket_client_receive_buffer", "socket_client_send_buffer", "socket_upstream_receive_buffer",
            "socket_upstream_send_buffer", "socks", "stats_", "strip_alt_svc_h3", "tcp_hosts",
            "tls_handshake_timeout", "tls_protocols", "transparent", "transparent_quic_port",
            "transparent_quic_relay_idle_timeout", "transparent_tls_port", "tunnel_", "upstream_drain_timeout",
            "upstream_max_connection_duration", "upstream_max_requests_per_connection",
            "use_shared_server_connection_pool");

    /** How somebody asks for a reload, for those that the watcher does not take by itself. */
    private static final String ASK = "kill -HUP <pid>, or POST /reload_config on the admin listener";

    /** Makes the settings that the proxy's flags and {@code file} give, which has the keys that can change only. */
    @FunctionalInterface
    public interface Parser {
        /**
         * Parses them, with no effect on anything.
         *
         * @param file the file's keys
         * @return the settings
         * @throws IOException if a file they name cannot be read
         */
        HttpProxyServerBootstrap parse(Properties file) throws IOException;
    }

    /** What became of a reload. */
    public enum Outcome { APPLIED, UNCHANGED, REFUSED }

    /**
     * A reload that is over.
     *
     * @param outcome what became of it
     * @param at when it ended
     * @param version the number of the settings in use then
     * @param changed the keys that changed in the file
     * @param withoutEffect those of them that change nothing: a flag wins over them, or a script, or another key
     * @param restart those of them that need a restart, for which it was refused
     * @param reason why it was refused, else null
     * @param reloaded what the proxy did, if it was applied, else null
     */
    public record Result(Outcome outcome, Instant at, long version, List<String> changed, List<String> withoutEffect,
            List<String> restart, String reason, HttpProxyServer.Reloaded reloaded) {}

    private final Path file;
    private final Parser parser;
    private final Set<String> others;
    private final List<Path> watched;
    /** The files as they were before the start read them. */
    private final java.util.Map<Path, Object> atStart;
    private DefaultHttpProxyServer server;

    // The reloading thread's.
    private volatile Properties inUse;
    private volatile DefaultHttpProxyServerBootstrap parsed;

    private final AtomicLong attempts = new AtomicLong();
    private final AtomicLong successes = new AtomicLong();
    private final AtomicLong failures = new AtomicLong();
    private volatile Result last;

    /** Guards the two below, and {@link #closed}. */
    private final Object turns = new Object();
    private CompletableFuture<Result> running;
    private CompletableFuture<Result> waiting;
    /** Whether somebody asked for the one that waits. */
    private boolean waitingAsked;
    private boolean closed;
    private ScheduledExecutorService watch;

    /**
     * @param file the file
     * @param atStart what it said at the start
     * @param parsed the settings that the file and the flags gave then
     * @param started the settings the proxy started with: what differs in them, a script has set, and it stays
     * @param parser parses the file's settings again
     * @param more files with logins, besides the one the file names: a flag's
     * @param looks what {@link #look} said of the files before the start read them
     */
    public ConfigReloader(Path file, Properties atStart, HttpProxyServerBootstrap parsed, HttpProxyServerBootstrap started,
            Parser parser, List<Path> more, java.util.Map<Path, Object> looks) {
        this.file = file.toAbsolutePath();
        this.atStart = new java.util.HashMap<>(looks);
        this.inUse = atStart;
        this.parsed = (DefaultHttpProxyServerBootstrap) parsed;
        // (Before the proxy reads them, as it is made.)
        for (Path f : keys(this.parsed)) this.atStart.put(f.toAbsolutePath(), look(f));
        this.others = LiveFields.differing(this.parsed, (DefaultHttpProxyServerBootstrap) started);
        this.parser = parser;
        this.watched = List.copyOf(more);
    }

    /**
     * Has {@code server} reloaded by this from now on, and its admin offer it; ended as the server stops.
     *
     * @param server the server, started
     */
    public void serve(HttpProxyServer server) {
        this.server = (DefaultHttpProxyServer) server;
        this.server.configReloader = this;
        if (this.server.stats.enabled) {
            var registry = this.server.stats.registry;
            registry.counter("config_reload.attempt", "Reloads of the configuration file", attempts::get);
            registry.counter("config_reload.success", "Reloads that were applied, or found nothing changed", successes::get);
            registry.counter("config_reload.failure", "Reloads that were refused, with nothing changed", failures::get);
            registry.gauge("config_reload.pending", "Whether the last reload was refused: what the files say is not in use",
                    () -> pending() ? 1 : 0);
            registry.gauge("config_reload.incomplete", "How many things the last reload that was taken could not do or close",
                    () -> this.server.notDone().size());
            registry.gauge("config_reload.version", "The number of the settings in use, from 1", this.server::version);
        }
        server.closeOnStop(this);
    }

    /** {@return the last reload that is over; null before the first} */
    public Result last() {
        return last;
    }

    /** Whether the last reload was refused, so that what runs is not what the files say. */
    boolean pending() {
        Result r = last;
        return r != null && r.outcome() == Outcome.REFUSED;
    }

    /**
     * Asks for a reload. If one runs, one more begins after it, whoever asks for it and however often.
     *
     * @return its result, once it is over; it never fails
     */
    public CompletableFuture<Result> request() {
        return request(true);
    }

    /** @param asked whether somebody says that the files are ready; else they only changed */
    private CompletableFuture<Result> request(boolean asked) {
        synchronized (turns) {
            if (closed) return CompletableFuture.completedFuture(refused("the proxy is stopping", List.of(), List.of()));
            if (running == null) {
                running = new CompletableFuture<>();
                start(running, asked);
                return running;
            }
            waitingAsked = waiting == null ? asked : waitingAsked || asked;
            if (waiting == null) waiting = new CompletableFuture<>();
            return waiting;
        }
    }

    private void start(CompletableFuture<Result> turn, boolean asked) {
        Thread.ofPlatform().daemon().name("microproxy-reload").start(() -> {
            Result result;
            try {
                result = reload(asked);
            } catch (Throwable t) {
                result = refused("it failed: " + t.getClass().getName(), List.of(), List.of());
            }
            synchronized (turns) {
                last = result;
                running = waiting;
                waiting = null;
                if (running != null) start(running, waitingAsked);
            }
            turn.complete(result);
        });
    }

    /** How many are running or waiting (for tests). */
    int turns() {
        synchronized (turns) {
            return (running != null ? 1 : 0) + (waiting != null ? 1 : 0);
        }
    }

    // ---- one reload -----------------------------------------------------------------------------

    /** Ends a reload because another one was taken since it began. */
    private static final class Overtaken extends RuntimeException {
        private static final long serialVersionUID = 1;
    }

    /** Refuses a reload, with a reason of our own: what others say of a file may have its values. */
    private static final class Refused extends Exception {
        private static final long serialVersionUID = 1;

        Refused(String reason) {
            super(reason);
        }
    }

    private Result reload(boolean asked) {
        attempts.incrementAndGet();
        for (int i = 0; i < READS; i++) {
            Result result = reloadOnce(asked);
            if (result != null) return result;
        }
        return done(refused("other reloads changed the settings each time this one was ready. Ask for it again: " + ASK,
                List.of(), List.of()));
    }

    /** @return null if the settings in use became others meanwhile: the files may have been read before those were made */
    private Result reloadOnce(boolean asked) {
        long version = server.version();
        List<String> changed = List.of();
        try {
            Properties next = read(asked);
            changed = changed(inUse, next);
            List<String> unknown = changed.stream().filter(k -> !known(k)).toList();
            if (!unknown.isEmpty()) return done(refused("there is no such key: " + String.join(", ", unknown), changed, List.of()));
            List<String> restart = changed.stream().filter(k -> !live(k)).toList();
            if (!restart.isEmpty()) {
                return done(refused("these need a restart: " + String.join(", ", restart), changed, restart));
            }
            if (!asked) {
                List<String> gone = changed.stream().filter(k -> next.getProperty(k) == null).toList();
                if (!gone.isEmpty()) {
                    throw new Refused("these keys are gone, and the file may not be written to its end: " + String.join(", ", gone)
                            + ". If that is meant, ask for it: " + ASK);
                }
            }
            DefaultHttpProxyServerBootstrap then = parse(next, changed, asked);
            Set<String> fields = LiveFields.differing(parsed, then);
            fields.removeAll(others);
            List<String> withoutEffect = withoutEffect(next, changed, then);
            // (The proxy reads these itself, as it takes the settings.)
            java.util.Map<Path, String> keys = new java.util.LinkedHashMap<>();
            for (Path f : keys(then)) {
                judged(f, asked, "a file with the keys of a JWT provider", "jwt_provider");
                // (Its content: one of the same size and time may be another.)
                keys.put(f, JwtAuthentication.digest(f));
            }
            // (Against what the providers in use were made from, which they read themselves.)
            JwtAuthentication jwt = server.live().jwt;
            boolean otherKeys = !keys.equals(jwt == null ? java.util.Map.of() : jwt.files());
            // (Whoever asks after a reload that could not do all has it tried again.)
            boolean again = asked && !server.notDone().isEmpty();
            boolean same = fields.isEmpty() && !otherKeys && !again;
            HttpProxyServer.Reloaded reloaded = null;
            if (!same) {
                // (No key changed, but what a file says that one names.)
                if (changed.isEmpty() && !fields.isEmpty()) changed = List.of("proxy_auth_file (its content)");
                else if (changed.isEmpty() && otherKeys) changed = List.of("jwt_provider (its files)");
                Runnable hook = prepared;
                if (Tls.TEST_HOOKS && hook != null) hook.run();
                reloaded = take(version, then, fields, changed, asked);
            }
            inUse = next;
            parsed = then;
            return done(new Result(same ? Outcome.UNCHANGED : Outcome.APPLIED, Instant.now(), server.version(), changed,
                    withoutEffect, List.of(), null, reloaded));
        } catch (Overtaken e) {
            return null;
        } catch (Refused e) {
            return done(refused(e.getMessage(), changed, List.of()));
        }
    }

    private HttpProxyServer.Reloaded take(long version, DefaultHttpProxyServerBootstrap then, Set<String> fields,
            List<String> changed, boolean asked) throws Refused {
        boolean[] open = new boolean[1];
        try {
            return server.reload(b -> {
                // (No other reload runs now.)
                if (server.version() != version) throw new Overtaken();
                DefaultHttpProxyServerBootstrap settings = (DefaultHttpProxyServerBootstrap) b;
                LiveFields.take(then, settings, fields);
                open[0] = true;
                settings.refuseOpenProxy();
                open[0] = false;
            }, !asked);
        } catch (Overtaken e) {
            throw e;
        } catch (DefaultHttpProxyServer.WeakerException e) {
            throw new Refused("these would take a protection away: " + String.join(", ", e.settings) + ". If that is meant, ask for it: "
                    + ASK);
        } catch (DefaultHttpProxyServer.NoKeysException e) {
            throw new Refused("the keys of these could not be fetched: " + String.join(", ", e.providers.stream().map(p -> "jwt_provider." + p).toList())
                    + ". Leave them out, or as they were, to take the rest");
        } catch (RuntimeException e) {
            if (server.isStopping()) throw new Refused("the proxy is stopping");
            if (open[0]) {
                throw new Refused("anybody who can reach the proxy could use it without a login: keep proxy_auth_file, or restart"
                        + " with allow_open_proxy if that is meant");
            }
            throw new Refused("these do not go together, or the servers of a cluster were not found: " + String.join(", ", changed)
                    + ". A start with this file says more");
        }
    }

    private Result refused(String reason, List<String> changed, List<String> restart) {
        return new Result(Outcome.REFUSED, Instant.now(), server.version(), changed, List.of(), restart, reason, null);
    }

    private Result done(Result r) {
        if (r.outcome() == Outcome.REFUSED) {
            failures.incrementAndGet();
            LOG.log(Level.WARNING, "the configuration file was not taken, and nothing has changed: " + r.reason());
        } else {
            successes.incrementAndGet();
            LOG.log(Level.INFO, "the configuration file was read again: " + (r.outcome() == Outcome.UNCHANGED ? "nothing has changed"
                    : "version " + r.version() + " is in use; changed: " + String.join(", ", r.changed()))
                    + (r.withoutEffect().isEmpty() ? "" : "; without effect, as a flag, a script or another setting wins: "
                            + String.join(", ", r.withoutEffect()))
                    + (r.reloaded() == null || r.reloaded().ended() == 0 ? "" : "; ended: " + r.reloaded().ended()));
        }
        return r;
    }

    /**
     * The settings of {@code all}, whose logins are read whole: the files are the same before and after.
     *
     * @param changed the keys that are others than those in use, one of which it is if they are not valid
     */
    private DefaultHttpProxyServerBootstrap parse(Properties all, List<String> changed, boolean asked) throws Refused {
        List<Path> logins = logins(all);
        for (int i = 0; i < READS; i++) {
            List<Object> before = new ArrayList<>();
            for (Path f : logins) before.add(judged(f, asked, "the file with the logins", "proxy_auth_file"));
            DefaultHttpProxyServerBootstrap then;
            try {
                then = parse(all);
            } catch (IOException | RuntimeException e) {
                then = null;
            }
            Runnable hook = loginsRead;
            if (Tls.TEST_HOOKS && hook != null) hook.run();
            if (!before.equals(logins.stream().map(ConfigReloader::look).toList())) {
                pause();
                continue;
            }
            if (then == null) throw new Refused(whyNot(all, changed));
            return then;
        }
        throw new Refused("the file with the logins changes as it is read: try again once it is written");
    }

    /**
     * What {@link #look} says of {@code file}, which decides who is let in; refused if everybody could write it, or it may
     * be cut off.
     *
     * @param what what to call it, as its path is a value
     * @param key the key that names it
     */
    private static Object judged(Path file, boolean asked, String what, String key) throws Refused {
        try {
            Object look = look(file);
            if (look.equals(NONE)) throw new Refused(what + " is gone, or cannot be read (" + key + ")");
            if (KeyFiles.changeableByAll(file) != null) {
                throw new Refused("every user of this machine can change " + what + ", or replace it (" + key
                        + "): chmod o-w it and its folder");
            }
            // (Half a set of keys is none.)
            if (!asked && key.equals("proxy_auth_file") && cut(Files.readAllBytes(file))) throw new Refused(cutOff(what));
            return look;
        } catch (IOException e) {
            throw new Refused(what + " cannot be read (" + key + ")");
        }
    }

    /** The files with the keys of {@code settings}' JWT providers, and what these are fetched by. */
    private static List<Path> keys(DefaultHttpProxyServerBootstrap settings) {
        List<Path> files = new ArrayList<>();
        for (org.microproxy.JwtProvider p : settings.jwtProviders) {
            p.localJwks().ifPresent(files::add);
            p.remoteJwksCaFile().ifPresent(files::add);
        }
        return files;
    }

    /** The files with logins: those of the flags, and that of {@code settings}. */
    private List<Path> logins(Properties settings) {
        List<Path> files = new ArrayList<>(watched);
        String named = settings.getProperty("proxy_auth_file");
        try {
            if (named != null) files.add(Path.of(named.strip()));
        } catch (java.nio.file.InvalidPathException e) {
            // (No file has that name: it is not valid, as parsing it says.)
        }
        return files;
    }

    /** Which key {@code all} is not valid for: no exception's text, which may have a value. */
    private String whyNot(Properties all, List<String> changed) {
        int line = loginsLine(all);
        if (line > 0) return "line " + line + " of the file with the logins is not valid (proxy_auth_file)";
        for (String key : changed.subList(0, Math.min(changed.size(), MAX_LOOKED_AT))) {
            if (parses(without(all, key))) return "the value of " + key + " is not valid, or does not go with the others";
        }
        return changed.isEmpty() ? "the file with the logins has none (proxy_auth_file)"
                : "the values of some of these are not valid, or do not go together: " + String.join(", ", changed);
    }

    /** The first line that is not valid of the files with logins; 0 for none. */
    private int loginsLine(Properties all) {
        for (Path f : logins(all)) {
            try {
                org.microproxy.extras.BasicCredentials.load(f);
            } catch (RuntimeException e) {
                java.util.regex.Matcher m = LINE.matcher(String.valueOf(e.getMessage()).substring(
                        Math.min(f.toString().length(), String.valueOf(e.getMessage()).length())));
                if (m.lookingAt()) return Integer.parseInt(m.group(1));
            }
        }
        return 0;
    }

    private static final Pattern LINE = Pattern.compile(" line (\\d{1,9}): ");

    private boolean parses(Properties p) {
        try {
            parse(p);
            return true;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    /** {@code next} with {@code key} as it is in use. */
    private Properties without(Properties next, String key) {
        Properties without = new Properties();
        next.stringPropertyNames().forEach(k -> without.setProperty(k, next.getProperty(k)));
        if (inUse.getProperty(key) == null) without.remove(key);
        else without.setProperty(key, inUse.getProperty(key));
        return without;
    }

    private DefaultHttpProxyServerBootstrap parse(Properties all) throws IOException {
        Properties can = new Properties();
        for (String key : all.stringPropertyNames()) {
            if (live(key) || CONTEXT.contains(key)) can.setProperty(key, all.getProperty(key));
        }
        return (DefaultHttpProxyServerBootstrap) parser.parse(can);
    }

    /** Whether there is a setting {@code key}. */
    static boolean known(String key) {
        if (live(key) || CONTEXT.contains(key) || RESTART_KEYS.contains(key)) return true;
        return RESTART_KEYS.stream().anyMatch(k -> (k.endsWith("_") || k.endsWith(".")) && key.startsWith(k));
    }

    /** Whether {@code key}'s setting can change while the proxy runs. */
    static boolean live(String key) {
        if (LIVE_KEYS.contains(key)) return true;
        for (String start : LIVE_KEYS) {
            if (start.endsWith(".") && key.startsWith(start)) return true;
        }
        return false;
    }

    private static List<String> changed(Properties from, Properties to) {
        Set<String> keys = new TreeSet<>(from.stringPropertyNames());
        keys.addAll(to.stringPropertyNames());
        keys.removeIf(k -> java.util.Objects.equals(from.getProperty(k), to.getProperty(k)));
        return List.copyOf(keys);
    }

    /** Those of {@code changed} without which {@code then} would be the same. */
    private List<String> withoutEffect(Properties next, List<String> changed, DefaultHttpProxyServerBootstrap then) {
        List<String> none = new ArrayList<>();
        for (String key : changed.subList(0, Math.min(changed.size(), MAX_LOOKED_AT))) {
            try {
                Set<String> fields = LiveFields.differing(parse(without(next, key)), then);
                fields.removeAll(others);
                if (fields.isEmpty()) none.add(key);
            } catch (IOException | RuntimeException e) {
                // (Not valid without it: it has one.)
            }
        }
        return none;
    }

    // ---- the file -------------------------------------------------------------------------------

    /** Where a file is and what it is like: another, or a changed one, differs. */
    private record Look(Path real, long size, long modified, Object key, Object changed) {
        static Look at(Path file) throws IOException {
            Path real = file.toRealPath();
            BasicFileAttributes a = Files.readAttributes(real, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!a.isRegularFile()) throw new IOException(file + " is not a file");
            return new Look(real, a.size(), a.lastModifiedTime().to(TimeUnit.NANOSECONDS), a.fileKey(), changed(real));
        }

        /** When the file or its owner or mode last changed, which nobody can set back; null where that is not kept. */
        private static Object changed(Path real) throws IOException {
            try {
                return Files.getAttribute(real, "unix:ctime", LinkOption.NOFOLLOW_LINKS);
            } catch (UnsupportedOperationException | IllegalArgumentException e) {
                return null;
            }
        }
    }

    /** What {@link #look} says of a file that is none. */
    private static final Object NONE = "none";

    /**
     * What {@code file} is like now, equal as long as nobody changes it.
     *
     * @param file the file
     * @return that
     */
    public static Object look(Path file) {
        try {
            return Look.at(file);
        } catch (IOException | RuntimeException e) {
            return NONE;
        }
    }

    /** Whether a file with {@code content} may be the beginning of one that is still being written: its last line has no end. */
    private static boolean cut(byte[] content) {
        return content.length > 0 && content[content.length - 1] != '\n' && content[content.length - 1] != '\r';
    }

    private static String cutOff(String what) {
        return "the last line of " + what + " has no end (no newline after it, or a backslash that goes on), and may be cut off: some"
                + " editors leave the newline out. Add it, or ask for it: " + ASK;
    }

    /** Whether the last line of {@code text} says that it goes on. */
    private static boolean goesOn(String text) {
        String last = text.stripTrailing();
        last = last.substring(Math.max(last.lastIndexOf('\n'), last.lastIndexOf('\r')) + 1);
        if (last.stripLeading().startsWith("#") || last.stripLeading().startsWith("!")) return false;
        int backslashes = 0;
        while (backslashes < last.length() && last.charAt(last.length() - 1 - backslashes) == '\\') backslashes++;
        return backslashes % 2 == 1;
    }

    /** Run once the files with logins have been read, before they are looked at again, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable loginsRead;

    /** Run once the file has been read, before it is looked at again, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable fileRead;

    /** Run once the settings of a reload are made, before they are taken, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable prepared;

    /**
     * The file's settings, read whole: one that changes meanwhile, or that a link leads to that changes, is read again,
     * and given up if it goes on so. Refused if every user of the machine could have written it.
     */
    private Properties read(boolean asked) throws Refused {
        for (int i = 0; i < READS; i++) {
            byte[] content;
            try {
                if (!Files.exists(file)) throw new Refused("there is no file " + file);
                if (!Files.isRegularFile(file)) throw new Refused(file + " is not a file");
                Look before = Look.at(file);
                String problem = KeyFiles.changeableByAll(file);
                if (problem != null) throw new Refused(problem);
                if (before.size() > MAX_BYTES) throw new Refused(file + " is larger than " + MAX_BYTES + " bytes");
                content = Files.readAllBytes(before.real());
                Runnable hook = fileRead;
                if (Tls.TEST_HOOKS && hook != null) hook.run();
                if (content.length != before.size() || !before.equals(look(file))) {
                    pause();
                    continue;
                }
            } catch (IOException e) {
                throw new Refused(file + " cannot be read (" + e.getClass().getSimpleName() + ")");
            }
            KeyFiles.warnIfOthersDecide(file);
            String text;
            try {
                text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(content)).toString();
            } catch (CharacterCodingException e) {
                throw new Refused(file + " is not UTF-8");
            }
            if (!asked && (cut(content) || goesOn(text))) throw new Refused(cutOff(file.toString()));
            Properties props = new RouteSettings.FileProperties();
            try {
                props.load(new StringReader(text));
            } catch (IOException | RuntimeException e) {
                throw new Refused(file + " is not a properties file, or has a cluster or a route twice");
            }
            // (One that is being written begins empty; one that is meant so would take every login away.)
            if (props.isEmpty()) throw new Refused(file + " has no settings");
            return props;
        }
        throw new Refused(file + " changes as it is read: try again once it is written");
    }

    private static void pause() throws Refused {
        try {
            Thread.sleep(100);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Refused("interrupted");
        }
    }

    // ---- watching -------------------------------------------------------------------------------

    /** Run after each look, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable looked;

    /** Set by tests: how often {@link #watch} looks. */
    static volatile long lookMillis = 1000;

    /** Set by tests: how often the watcher says again that a file is not in use. */
    static volatile long remindMillis = TimeUnit.MINUTES.toMillis(10);

    /**
     * Looks at the file, and the logins it names, every second, and asks for a reload once they are others than those
     * last tried, and the same at two looks in a row: one that is being written is left alone.
     */
    public void watch() {
        synchronized (turns) {
            if (closed || watch != null) return;
            watch = Executors.newSingleThreadScheduledExecutor(
                    Thread.ofPlatform().daemon().name("microproxy-config-watch").factory());
            // (What the start read, not what is there now: somebody may have changed it in between.)
            Object[] tried = {files().stream().map(f -> atStart.getOrDefault(f.toAbsolutePath(), look(f))).toList()};
            Object[] before = {tried[0]};
            watch.scheduleWithFixedDelay(() -> {
                Object now = files().stream().map(ConfigReloader::look).toList();
                if (now.equals(before[0]) && !now.equals(tried[0])) {
                    tried[0] = now;
                    request(false);
                }
                before[0] = now;
                remind();
                Runnable hook = looked;
                if (Tls.TEST_HOOKS && hook != null) hook.run();
            }, lookMillis, lookMillis, TimeUnit.MILLISECONDS);
        }
    }

    /** Of the watcher's thread: which refusal was said again, and when it was said last. */
    private Result reminded;
    private long saidAt;

    /** Says again that a file is not in use, and why, for as long as that is so: who took a login away may not read the log. */
    private void remind() {
        Result r = last;
        List<String> notDone = server.notDone();
        if (r == null || r.outcome() != Outcome.REFUSED && notDone.isEmpty()) return;
        long now = System.nanoTime();
        if (r != reminded) {
            reminded = r;
            saidAt = now;
        } else if (now - saidAt >= TimeUnit.MILLISECONDS.toNanos(remindMillis)) {
            saidAt = now;
            if (r.outcome() == Outcome.REFUSED) {
                LOG.log(Level.WARNING, "the configuration file, or a file it names, has changed and is still not in use: " + r.reason());
            }
            if (!notDone.isEmpty()) {
                LOG.log(Level.WARNING, "a reload is in use, but could not do or close all: " + String.join(", ", notDone)
                        + ". To have it tried again: " + ASK);
            }
        }
    }

    private List<Path> files() {
        List<Path> files = new ArrayList<>(List.of(file));
        files.addAll(logins(inUse));
        files.addAll(keys(parsed));
        return files;
    }

    /** No more reloads: the one that runs ends by itself, and one that waits is refused. */
    @Override
    public void close() {
        CompletableFuture<Result> never;
        synchronized (turns) {
            closed = true;
            never = waiting;
            waiting = null;
            if (watch != null) watch.shutdownNow();
        }
        if (never != null) never.complete(refused("the proxy is stopping", List.of(), List.of()));
    }

    /** The name of the cluster that {@code sentence} is about ({@link HttpProxyServer.Reloaded#unhealthy}). */
    private static String cluster(String sentence) {
        String start = "the cluster ";
        int end = sentence.indexOf(": none of its");
        return sentence.startsWith(start) && end > 0 ? sentence.substring(start.length(), end) : "a cluster";
    }

    /** The last reload, for the admin's answers: no value of a setting. */
    static java.util.Map<String, Object> described(Result r) {
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("result", r.outcome().name().toLowerCase(Locale.ROOT));
        m.put("at", r.at().toString());
        m.put("version", r.version());
        m.put("changed", r.changed());
        m.put("without_effect", r.withoutEffect());
        if (r.reason() != null) {
            m.put("reason", r.reason());
            m.put("needs_restart", r.restart());
        }
        if (r.reloaded() != null) {
            // (The settings only: what is said of them may name servers, and is in the log.)
            m.put("weaker", r.reloaded().weaker().stream().map(w -> w.substring(0, w.indexOf(": "))).distinct().toList());
            m.put("ended", r.reloaded().ended());
            m.put("ended_unjudged", r.reloaded().unjudged());
            m.put("not_ended", r.reloaded().notEnded());
            // (Their names, which their keys have too.)
            m.put("unhealthy", r.reloaded().unhealthy().stream().map(ConfigReloader::cluster).toList());
        }
        return m;
    }
}

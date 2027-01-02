package org.microproxy.impl;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.lang.System.Logger.Level;
import java.lang.management.ManagementFactory;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.regex.PatternSyntaxException;
import org.microproxy.FlowTracer;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.PoolMetrics;
import org.microproxy.ServerState;
import org.microproxy.dns.DnssecHostResolver;
import org.microproxy.stats.Counter;
import org.microproxy.stats.Gauge;
import org.microproxy.stats.Histogram;
import org.microproxy.stats.Metric;
import org.microproxy.stats.StatsFormatter;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.TagExtractor;
import org.microproxy.tls.CertificateFiles;

/**
 * The admin listener: Envoy's admin API, reimplemented on the JDK's {@code com.sun.net.httpserver}
 * (module {@code jdk.httpserver}), on a listener of its own. Reads are {@code GET} (and {@code
 * HEAD}); what changes the proxy is {@code POST}; another method gets {@code 405}. With a token,
 * every path but {@code /ready} needs it. Bound to a loopback address, it answers only requests
 * whose {@code Host} is a loopback name or address (against DNS rebinding); it refuses every
 * {@code POST} that a browser made for a page ({@code Origin}).
 *
 * <p>The same class serves the read-only stats listener ({@link #startStats}): only {@link
 * #STATS_PATHS}, and extra paths that answer as them, with no token.
 */
final class AdminServer {

    private static final System.Logger LOG = System.getLogger(AdminServer.class.getName());
    static final String TEXT = "text/plain; charset=utf-8";
    static final String JSON = "application/json";
    private static final Set<String> GET = Set.of("GET", "HEAD");
    private static final Set<String> POST = Set.of("POST");
    private static final Set<String> GET_POST = Set.of("GET", "HEAD", "POST");
    /** What the read-only stats listener answers (and {@code /}, the list of them). */
    static final List<String> STATS_PATHS = List.of("/stats", "/stats/prometheus", "/ready", "/live");
    /**
     * How long a request for the stats may take, once its head is read, until its dump begins, and
     * with a {@code ?filter=} until it is made; a plain filter takes some 0.2 s for 100,000 metrics.
     */
    private static final Duration STATS_TIME = Duration.ofSeconds(2);
    /** How many requests for the stats wait while others are made; one more is refused. */
    private static final int STATS_WAITING = 16;
    /** How many requests are served at once; when one more comes, the first of those that wait is cut off. */
    static final int MAX_REQUESTS = 64;
    /** How long a request's head may take, from its first byte on. */
    static volatile Duration headTime = Duration.ofSeconds(5);
    /** How long a client may take to read an answer, and to send the body it announced, which is not used. */
    static volatile Duration answerTime = Duration.ofSeconds(10);

    private final DefaultHttpProxyServer server;
    private final HttpServer http;
    private final AdminRequests requests;
    /** What makes the dumps of the stats: few at once, and few that wait. */
    private final ThreadPoolExecutor dumps;
    /** The token as bytes, for a comparison in constant time; null for none. */
    private final byte[] token;
    private final boolean tokenHasColon;
    /** Whether the listener is bound to a loopback address, so that only loopback hosts are answered. */
    private final boolean loopback;
    private final List<Endpoint> endpoints;
    /** Whether this is the stats listener: reads of the stats and the health only, no token. */
    private final boolean statsOnly;
    /** The stats listener's extra paths, each to the path it answers as. */
    private final Map<String, String> aliases;

    /** An admin path: what it shows, the methods it takes and what answers it. */
    private record Endpoint(String path, String help, Set<String> methods, Handler handler) {}

    @FunctionalInterface
    private interface Handler {
        Reply handle(Map<String, String> params, String method);
    }

    /** What {@code make} gives, for a thread of the dumps to make: it must begin before {@code deadline}, a nanoTime. */
    private record Dump(long deadline, Supplier<Reply> make) {}

    /**
     * An answer: its status, content type, body and extra headers, and what to do once it is sent (or
     * null); or, if {@code dump} is not null, only that.
     */
    record Reply(int status, String contentType, String body, Map<String, String> headers, Runnable then, Dump dump) {
        Reply(int status, String contentType, String body, Map<String, String> headers) {
            this(status, contentType, body, headers, null, null);
        }

        static Reply dump(long deadline, Supplier<Reply> make) {
            return new Reply(0, null, null, null, null, new Dump(deadline, make));
        }

        static Reply text(int status, String body) {
            return new Reply(status, TEXT, body, Map.of());
        }

        static Reply json(Object value) {
            return new Reply(200, JSON, AdminJson.write(value), Map.of());
        }
    }

    private AdminServer(DefaultHttpProxyServer server, HttpServer http, AdminRequests requests,
            ThreadPoolExecutor dumps, String token, boolean statsOnly, Map<String, String> aliases) {
        this.statsOnly = statsOnly;
        this.aliases = aliases;
        this.server = server;
        this.http = http;
        this.requests = requests;
        this.dumps = dumps;
        this.token = token == null ? null : token.getBytes(StandardCharsets.UTF_8);
        this.tokenHasColon = token != null && token.indexOf(':') >= 0;
        InetAddress bound = http.getAddress().getAddress();
        this.loopback = bound != null && bound.isLoopbackAddress();
        List<Endpoint> all = List.of(
                new Endpoint("/", "this list of the admin's paths", GET, (p, m) -> Reply.text(200, help())),
                new Endpoint("/help", "the same", GET, (p, m) -> Reply.text(200, help())),
                new Endpoint("/stats", "the stats as name: value lines; ?filter=<regex> keeps the names it finds, "
                        + "?usedonly those with a value, ?format=json or prometheus", GET, (p, m) -> stats(p)),
                new Endpoint("/stats/prometheus", "the stats in Prometheus's text format 0.0.4; ?filter=, ?usedonly",
                        GET, (p, m) -> prometheus(p)),
                new Endpoint("/ready", "200 LIVE when ready for traffic, else 503 and the state "
                        + "(DRAINING, INITIALIZING, HEALTH_CHECK_FAILED, OVERLOADED, NOT_ACCEPTING, NOT_READY); needs"
                        + " no token", GET,
                        (p, m) -> ready()),
                new Endpoint("/live", "200 ALIVE unless the proxy has stopped or its listener no longer accepts "
                        + "(503 and STOPPED or NOT_ACCEPTING), for a liveness probe", GET, (p, m) -> live()),
                new Endpoint("/server_info", "version, state, uptime, listeners, features, JVM and command line (JSON)",
                        GET, (p, m) -> Reply.json(serverInfo())),
                new Endpoint("/listeners", "the listeners, their addresses and protocols; ?format=json", GET,
                        (p, m) -> listeners(p)),
                new Endpoint("/clusters", "the upstream clusters, their stats, pool and health; ?format=json", GET,
                        (p, m) -> clusters(p)),
                new Endpoint("/tunnels", "a relay's connected agents by backend: each agent's id, address, age, "
                        + "active streams and requests; ?format=json", GET, (p, m) -> tunnels(p)),
                new Endpoint("/config_dump", "the configuration in effect, secrets redacted (JSON)", GET,
                        (p, m) -> Reply.json(AdminConfigDump.dump(server, address()))),
                new Endpoint("/certs", "the TLS listener's certificates, their names and expiry, and how their last reload "
                        + "went (JSON)", GET, (p, m) -> Reply.json(ListenerCertificates.describe(server.sslContextSource))),
                new Endpoint("/reload_certs", "POST: read the TLS listener's certificate files again now", POST,
                        (p, m) -> reloadCerts()),
                new Endpoint("/reload_config", "POST: read the file of --config again now, and take what changed: all of it "
                        + "or nothing (JSON)", POST, (p, m) -> reloadConfig()),
                new Endpoint("/logging", "the loggers and their levels; POST ?level=<level> sets them all, "
                        + "POST ?<logger>=<level> one", GET_POST, this::logging),
                new Endpoint("/healthcheck/fail", "POST: fail the health check (/ready and the health-check path "
                        + "answer 503, and connections drain)", POST, (p, m) -> healthCheck(true)),
                new Endpoint("/healthcheck/ok", "POST: restore the health check", POST, (p, m) -> healthCheck(false)),
                new Endpoint("/drain_listeners", "POST: stop accepting connections; ?graceful drains for the drain "
                        + "time first; ?inboundonly is accepted (every proxy listener is inbound)", POST,
                        (p, m) -> drainListeners(p)),
                new Endpoint("/quitquitquit", "POST: stop the proxy gracefully", POST, (p, m) -> quit()),
                new Endpoint("/overload", "the overload manager's resource pressures and actions (JSON)", GET,
                        (p, m) -> Reply.json(server.overload.describe())));
        this.endpoints = !statsOnly ? all : all.stream()
                .filter(e -> e.path.equals("/") || STATS_PATHS.contains(e.path)).toList();
    }

    /**
     * Whether {@code address} is loopback: the address it holds, or, for an unresolved one, every
     * address its host name resolves to. A wildcard address, an interface address and a name that
     * does not resolve are not.
     */
    static boolean isLoopback(InetSocketAddress address) {
        java.net.InetAddress bound = address.getAddress();
        if (bound != null) return bound.isLoopbackAddress();
        try {
            java.net.InetAddress[] all = java.net.InetAddress.getAllByName(address.getHostString());
            for (java.net.InetAddress a : all) {
                if (!a.isLoopbackAddress()) return false;
            }
            return all.length > 0;
        } catch (java.net.UnknownHostException e) {
            return false;
        }
    }

    /**
     * Refuses an admin listener that can stop the proxy and has no token on an address that is not
     * loopback, unless {@code insecure} allows it. The stats listener serves no mutating path and
     * is not subject to this.
     *
     * @throws IllegalStateException if {@code address} is not loopback, {@code token} is null and {@code insecure} is false
     */
    static void requireTokenOffLoopback(InetSocketAddress address, String token, boolean insecure) {
        if (token != null || insecure || isLoopback(address)) return;
        throw new IllegalStateException("the admin listener would bind " + hostPort(address) + ", which is not a loopback"
                + " address, with no admin token: anyone who can reach it could stop or drain the proxy. Set"
                + " --admin-token or --admin-token-file (withAdminToken), bind to a loopback address, or pass"
                + " --admin-insecure (withAdminInsecure) to run it unauthenticated");
    }

    /**
     * Starts the admin listener for {@code server} at {@code address}.
     *
     * @param token what requests must present, or null for nothing
     * @throws IOException if the address cannot be bound
     */
    static AdminServer start(DefaultHttpProxyServer server, InetSocketAddress address, String token) throws IOException {
        HttpServer http = HttpServer.create(address, 0);
        return start(server, http, "-admin-", token, false, Map.of());
    }

    /**
     * Starts the read-only stats listener for {@code server} at {@code address}: {@link
     * #STATS_PATHS}, and {@code aliases} answering as them.
     *
     * @throws IOException if the address cannot be bound
     */
    static AdminServer startStats(DefaultHttpProxyServer server, InetSocketAddress address,
            Map<String, String> aliases) throws IOException {
        return start(server, HttpServer.create(address, 0), "-stats-", null, true, aliases);
    }

    private static AdminServer start(DefaultHttpProxyServer server, HttpServer http, String threads, String token,
            boolean statsOnly, Map<String, String> aliases) {
        AdminRequests requests = new AdminRequests(server.name + threads, MAX_REQUESTS, headTime);
        ThreadPoolExecutor dumps = new ThreadPoolExecutor(2, 2, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(STATS_WAITING),
                Thread.ofPlatform().name(server.name + threads + "dump-", 0).daemon(true).factory());
        try {
            AdminServer admin = new AdminServer(server, http, requests, dumps, token, statsOnly, aliases);
            http.setExecutor(requests);
            http.createContext("/", admin::handle);
            http.start();
            return admin;
        } catch (RuntimeException | Error e) {
            // The address is bound already (HttpServer.create): release it, and the threads.
            http.stop(0);
            requests.stop();
            dumps.shutdownNow();
            throw e;
        }
    }

    /** {@return the address the listener is bound to, with its port} */
    InetSocketAddress address() {
        return http.getAddress();
    }

    /** Closes the listener at once. */
    void stop() {
        http.stop(0);
        requests.stop();
        dumps.shutdownNow();
    }

    // ---------------------------------------------------------------------------------------
    // Requests
    // ---------------------------------------------------------------------------------------

    /** The path {@code exchange} asks for, or the one it answers as. */
    private String path(HttpExchange exchange) {
        String path = exchange.getRequestURI().getPath();
        return aliases.getOrDefault(path, path);
    }

    private void handle(HttpExchange exchange) throws IOException {
        try {
            requests.working();
            Reply reply;
            try {
                reply = dispatch(exchange);
                if (reply.dump != null) reply = dump(reply.dump);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "admin " + exchange.getRequestURI() + " failed", e);
                reply = Reply.text(500, "error: " + e + "\n");
            }
            requests.waiting(answerTime);
            try {
                send(exchange, reply);
            } finally {
                exchange.close();
                if (reply.then != null) reply.then.run();
            }
        } catch (IOException e) {
            LOG.log(Level.DEBUG, "admin client went away: " + e);
            // (To the JDK's server, which then forgets the connection.)
            throw e;
        }
    }

    /**
     * What {@code wanted} gives, or that it could not begin in time. The request may be cut off while
     * it waits for that.
     */
    private Reply dump(Dump wanted) throws IOException {
        AtomicBoolean begun = new AtomicBoolean();
        FutureTask<Reply> dump = new FutureTask<>(() -> begun.compareAndSet(false, true) ? wanted.make.get() : null);
        try {
            dumps.execute(dump);
        } catch (RejectedExecutionException e) {
            return Reply.text(503, "too many requests for the stats wait: try again\n");
        }
        requests.waiting(null);
        try {
            try {
                return dump.get(wanted.deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
            } catch (TimeoutException e) {
                return begun.compareAndSet(false, true) ? tooLate() : dump.get();
            }
        } catch (InterruptedException e) {
            throw new InterruptedIOException("cut off");
        } catch (ExecutionException e) {
            throw new IllegalStateException(e.getCause());
        } finally {
            dumps.remove(dump);
            requests.working();
        }
    }

    private Reply dispatch(HttpExchange exchange) {
        Headers headers = exchange.getRequestHeaders();
        if (loopback && !loopbackHost(headers.getFirst("Host"))) {
            return Reply.text(403, "the admin listener is bound to a loopback address and answers loopback hosts only\n");
        }
        String path = path(exchange);
        if (!"/ready".equals(path) && !authorized(headers.getFirst("Authorization"))) {
            Map<String, String> challenge = new LinkedHashMap<>();
            challenge.put("WWW-Authenticate", "Bearer realm=\"MicroProxy admin\"");
            return new Reply(401, TEXT, "the admin listener needs its token: Authorization: Bearer <token>\n", challenge);
        }
        Endpoint endpoint = endpoints.stream().filter(e -> e.path.equals(path)).findFirst().orElse(null);
        if (endpoint == null) return Reply.text(404, "invalid path: " + path + "\n\n" + help());
        String method = exchange.getRequestMethod().toUpperCase(Locale.ROOT);
        if (!endpoint.methods.contains(method)) {
            String allowed = String.join(", ", new java.util.TreeSet<>(endpoint.methods));
            return new Reply(405, TEXT, path + " takes " + allowed + ", not " + method
                    + (endpoint.methods.equals(POST) ? ": it changes the proxy\n" : "\n"), Map.of("Allow", allowed));
        }
        if (method.equals("POST") && headers.containsKey("Origin")) {
            // A browser's request for a page, not an operator's: a form on any site can POST to localhost.
            return Reply.text(403, "requests made by web pages (with an Origin) are refused\n");
        }
        Map<String, String> params;
        try {
            params = params(exchange.getRequestURI().getRawQuery());
        } catch (IllegalArgumentException e) {
            return Reply.text(400, "bad query: " + e.getMessage() + "\n");
        }
        return endpoint.handler.handle(params, method);
    }

    /**
     * The query's parameters, percent-decoded, in their order; one without {@code =} has the value
     * {@code ""}. A {@code +} stays a plus, as a regular expression in {@code ?filter=} means it.
     */
    static Map<String, String> params(String rawQuery) {
        Map<String, String> params = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) return params;
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            params.put(decode(eq < 0 ? pair : pair.substring(0, eq)), eq < 0 ? "" : decode(pair.substring(eq + 1)));
        }
        return params;
    }

    private static String decode(String s) {
        return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
    }

    /** Whether {@code host} (a Host header) names this machine's loopback: {@code localhost} or a loopback address. */
    static boolean loopbackHost(String host) {
        if (host == null) return true;
        String h = host.strip();
        if (h.startsWith("[")) {
            int end = h.indexOf(']');
            h = end < 0 ? h : h.substring(1, end);
        } else if (h.indexOf(':') >= 0 && h.indexOf(':') == h.lastIndexOf(':')) {
            h = h.substring(0, h.indexOf(':'));
        }
        h = h.toLowerCase(Locale.ROOT);
        if (h.equals("localhost") || h.endsWith(".localhost")) return true;
        // Only literals: a name is never resolved here.
        if (!h.matches("[0-9.]+|[0-9a-f:]+")) return false;
        try {
            return InetAddress.getByName(h).isLoopbackAddress();
        } catch (IOException e) {
            return false;
        }
    }

    /** Whether {@code authorization} carries the token, or none is needed. */
    private boolean authorized(String authorization) {
        if (token == null) return true;
        if (authorization == null) return false;
        String a = authorization.strip();
        int space = a.indexOf(' ');
        if (space < 0) return false;
        String scheme = a.substring(0, space);
        String credentials = a.substring(space + 1).strip();
        if (scheme.equalsIgnoreCase("Bearer")) return matches(credentials);
        if (!scheme.equalsIgnoreCase("Basic")) return false;
        String decoded;
        try {
            decoded = new String(Base64.getDecoder().decode(credentials), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (tokenHasColon) return matches(decoded);
        int colon = decoded.indexOf(':');
        return colon >= 0 && matches(decoded.substring(colon + 1));
    }

    private boolean matches(String presented) {
        return MessageDigest.isEqual(token, presented.getBytes(StandardCharsets.UTF_8));
    }

    private static void send(HttpExchange exchange, Reply reply) throws IOException {
        boolean head = "HEAD".equalsIgnoreCase(exchange.getRequestMethod());
        byte[] body = reply.body.getBytes(StandardCharsets.UTF_8);
        // An answer without a body closes the exchange, which would hide that the announced body did
        // not come: the JDK's server would keep the connection it closed. So that is read first.
        if (head || body.length == 0) exchange.getRequestBody().close();
        Headers h = exchange.getResponseHeaders();
        h.set("Content-Type", reply.contentType);
        h.set("Cache-Control", "no-cache, max-age=0");
        h.set("X-Content-Type-Options", "nosniff");
        reply.headers.forEach(h::add);
        if (reply.status == 401) h.add("WWW-Authenticate", "Basic realm=\"MicroProxy admin\", charset=\"UTF-8\"");
        exchange.sendResponseHeaders(reply.status, head || body.length == 0 ? -1 : body.length);
        if (!head && body.length > 0) {
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Endpoints
    // ---------------------------------------------------------------------------------------

    private String help() {
        StringBuilder sb = new StringBuilder(statsOnly ? "stats listener paths are:\n" : "admin commands are:\n");
        for (Endpoint e : endpoints) sb.append("  ").append(e.path).append(": ").append(e.help).append('\n');
        aliases.forEach((alias, path) -> sb.append("  ").append(alias).append(": as ").append(path).append('\n'));
        return sb.toString();
    }

    private StatsRegistry registry() {
        return server.stats.registry;
    }

    /**
     * The stats, for a thread of the dumps to make. The filter is compiled here, so that one that is
     * not valid does not wait: its bounds make that short.
     */
    private Reply stats(Map<String, String> params) {
        long deadline = System.nanoTime() + STATS_TIME.toNanos();
        String format = params.getOrDefault("format", "text");
        if (!List.of("text", "", "json", "prometheus").contains(format)) {
            return Reply.text(400, "unknown format: " + format + "; expected text, json or prometheus\n");
        }
        String filter = params.getOrDefault("filter", "");
        StatsFilter names;
        try {
            names = filter.isEmpty() ? null : new StatsFilter(filter, deadline);
        } catch (PatternSyntaxException e) {
            return Reply.text(400, "invalid regex in filter: " + e.getDescription() + "\n");
        }
        Predicate<Metric> found = names == null ? m -> true : m -> names.find(m.name());
        Predicate<Metric> include = params.containsKey("usedonly") ? found.and(StatsFormatter::used) : found;
        return Reply.dump(deadline, () -> {
            // (Its turn may have come too late.)
            if (System.nanoTime() - deadline > 0) return tooLate();
            try {
                Reply reply = switch (format) {
                    case "json" -> new Reply(200, JSON, StatsFormatter.json(registry(), include), Map.of());
                    case "prometheus" -> new Reply(200, StatsFormatter.PROMETHEUS_CONTENT_TYPE,
                            StatsFormatter.prometheus(registry(), include), Map.of());
                    default -> Reply.text(200, StatsFormatter.text(registry(), include));
                };
                return names != null && System.nanoTime() - deadline > 0 ? tooLate() : reply;
            } catch (StatsFilter.TimeoutException e) {
                return tooLate();
            }
        });
    }

    private static Reply tooLate() {
        return Reply.text(503, "the stats were not ready within " + STATS_TIME.toSeconds()
                + " s: the listener is busy, or the filter costly\n");
    }

    private Reply prometheus(Map<String, String> params) {
        Map<String, String> p = new LinkedHashMap<>(params);
        p.put("format", "prometheus");
        return stats(p);
    }

    private Reply ready() {
        ServerState state = server.state();
        if (state != ServerState.LIVE) return Reply.text(503, state.name() + "\n");
        if (server.isHealthCheckFailed()) return Reply.text(503, "HEALTH_CHECK_FAILED\n");
        if (server.overload.failsReadiness()) return Reply.text(503, "OVERLOADED\n");
        if (!server.acceptsEverywhere()) return Reply.text(503, "NOT_ACCEPTING\n");
        if (!server.readinessCheckPasses()) return Reply.text(503, "NOT_READY\n");
        return Reply.text(200, "LIVE\n");
    }

    /**
     * Alive unless stopped, or LIVE with a listener that no longer accepts. Starting and draining
     * are alive: a liveness probe must not restart a proxy that is finishing its exchanges.
     */
    private Reply live() {
        ServerState state = server.state();
        if (state == ServerState.STOPPED) return Reply.text(503, "STOPPED\n");
        if (state == ServerState.LIVE && !server.accepting()) return Reply.text(503, "NOT_ACCEPTING\n");
        return Reply.text(200, "ALIVE\n");
    }

    private Reply reloadCerts() {
        if (!(server.sslContextSource instanceof CertificateFiles files)) {
            return Reply.text(400, "the listener has no certificates from files\n");
        }
        try {
            return Reply.text(200, files.reload() ? "OK\n" : "OK: the certificates are the same\n");
        } catch (IOException e) {
            return Reply.text(500, "what could be read is in use, and what the rest held before stays: " + e.getMessage() + "\n");
        }
    }

    /** How long {@code /reload_config} waits for the reload, which looks names up and checks servers and logins. */
    private static final long RELOAD_WAIT_SECONDS = 60;

    private Reply reloadConfig() {
        ConfigReloader reloader = server.configReloader;
        if (reloader == null) return Reply.text(400, "the proxy was started without --config: there is no file to read again\n");
        ConfigReloader.Result result;
        try {
            result = reloader.request().get(RELOAD_WAIT_SECONDS, java.util.concurrent.TimeUnit.SECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            return Reply.text(202, "the reload goes on: /config_dump says how it ended\n");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Reply.text(503, "the proxy is stopping\n");
        } catch (java.util.concurrent.ExecutionException e) {
            return Reply.text(500, "the reload failed\n");
        }
        return new Reply(result.outcome() == ConfigReloader.Outcome.REFUSED ? 409 : 200, JSON,
                AdminJson.write(ConfigReloader.described(result)), Map.of());
    }

    private Reply healthCheck(boolean fail) {
        server.setHealthCheckFailed(fail);
        return Reply.text(200, "OK\n");
    }

    private Reply drainListeners(Map<String, String> params) {
        if (params.containsKey("graceful")) {
            // Begun before the answer, so that /ready fails once the client has it; the drain time
            // is not waited for.
            if (server.beginDrain(server.drainTime)) {
                Thread.ofVirtual().name(server.name + "-drain").start(server::endDrain);
            }
        } else {
            server.stopListeners();
        }
        return Reply.text(200, "OK\n");
    }

    private Reply quit() {
        // Once answered: stopping closes this listener. A platform thread, not a daemon: the JVM
        // lives until the proxy has stopped.
        return new Reply(200, TEXT, "OK\n", Map.of(),
                () -> Thread.ofPlatform().name(server.name + "-quit").start(server::stop), null);
    }

    private Reply logging(Map<String, String> params, String method) {
        if (method.equals("POST") && !params.isEmpty()) {
            try {
                AdminLogging.set(params);
            } catch (IllegalArgumentException e) {
                return Reply.text(400, e.getMessage() + "\n");
            } catch (IllegalStateException e) {
                return Reply.text(501, e.getMessage() + "\n");
            }
        }
        return Reply.text(200, AdminLogging.list());
    }

    // ---------------------------------------------------------------------------------------
    // /server_info, /listeners, /clusters
    // ---------------------------------------------------------------------------------------

    private Map<String, Object> serverInfo() {
        Map<String, Object> info = new LinkedHashMap<>();
        long uptime = (System.nanoTime() - server.startNanos) / 1_000_000_000L;
        info.put("version", version());
        info.put("state", server.state().name());
        info.put("health_check_failed", server.isHealthCheckFailed());
        info.put("uptime_current_epoch", uptime + "s");
        info.put("uptime_all_epochs", uptime + "s");
        info.put("name", server.name);
        info.put("open_connections", server.openConnections());
        info.put("listeners", listenerList());
        Map<String, Object> admin = new LinkedHashMap<>();
        admin.put("address", hostPort(address()));
        admin.put("token", token != null);
        info.put("admin", admin);
        info.put("drain", Map.of("time", server.drainTime.toString(), "strategy",
                server.drainStrategy.name().toLowerCase(Locale.ROOT)));
        info.put("features", features());
        Map<String, Object> jvm = new LinkedHashMap<>();
        jvm.put("version", Runtime.version().toString());
        jvm.put("vendor", System.getProperty("java.vendor"));
        jvm.put("vm", System.getProperty("java.vm.name"));
        jvm.put("os", System.getProperty("os.name") + " " + System.getProperty("os.version") + " "
                + System.getProperty("os.arch"));
        jvm.put("pid", ProcessHandle.current().pid());
        jvm.put("processors", Runtime.getRuntime().availableProcessors());
        jvm.put("max_heap_bytes", Runtime.getRuntime().maxMemory());
        jvm.put("uptime", ManagementFactory.getRuntimeMXBean().getUptime() / 1000 + "s");
        jvm.put("logging", AdminLogging.backend());
        info.put("jvm", jvm);
        info.put("command_line_options", AdminConfigDump.commandLine(server.config.commandLineOptions));
        return info;
    }

    /** The proxy's version, from the jar (as Maven filtered it), else its manifest, else {@code unknown}. */
    static String version() {
        try (InputStream in = AdminServer.class.getResourceAsStream("/org/microproxy/version.properties")) {
            if (in != null) {
                Properties p = new Properties();
                p.load(in);
                String v = p.getProperty("version", "");
                if (!v.isEmpty() && !v.startsWith("${")) return v;
            }
        } catch (IOException e) {
            // fall back
        }
        String v = AdminServer.class.getPackage().getImplementationVersion();
        return v != null ? v : "unknown";
    }

    /** What the proxy does, by Envoy-like feature name. */
    private Map<String, Object> features() {
        LiveSettings live = server.live();
        Map<String, Object> f = new LinkedHashMap<>();
        f.put("http1", true);
        // Served inside intercepted TLS and on the TLS listener: on by default, it is in use only
        // on a proxy that has either.
        f.put("h2", server.http2 && (server.mitmManager != null || server.sslContextSource != null));
        f.put("h2_upstream", server.http2Upstream);
        f.put("h2c", server.http2Cleartext);
        f.put("h3", server.http3);
        f.put("h3_upstream", server.http3Origins != null);
        f.put("quic", server.http3 || server.http3Origins != null || server.transparentQuicPort >= 0);
        f.put("transparent_quic", server.transparentQuicPort >= 0);
        f.put("masque", server.connectUdpTemplate != null);
        f.put("socks", server.socksServer || server.socksDetection);
        f.put("mitm", server.mitmManager != null);
        f.put("transparent", server.transparent);
        // (A relay serves its users as a reverse proxy does, but has no upstream.)
        f.put("reverse_proxy", server.reverseProxy != null && server.relay == null);
        f.put("tls_listener", server.sslContextSource != null);
        f.put("proxy_protocol", server.acceptProxyProtocol || server.sendProxyProtocol);
        f.put("proxy_authentication", live.proxyAuthenticator != null);
        f.put("chained_proxies", live.chainProxyManager != null);
        f.put("shared_pool", server.pool != null);
        f.put("cache", server.config.httpCache != null);
        f.put("replay", hasFilter(live.filtersSource, "org.microproxy.extras.ServerReplay"));
        f.put("scripting", hasFilter(live.filtersSource, "org.microproxy.starlark."));
        f.put("dnssec", server.config.serverResolver instanceof DnssecHostResolver);
        f.put("metrics", registry().enabled());
        f.put("tracing", server.tracer != FlowTracer.NOOP);
        f.put("health_check_path", server.healthCheckPath != null);
        f.put("overload_manager", server.overload.enabled());
        return f;
    }

    /** Whether a filters source whose class name starts with {@code prefix} is among {@code source}'s. */
    static boolean hasFilter(HttpFiltersSource source, String prefix) {
        if (source == null) return false;
        if (source.getClass().getName().startsWith(prefix)) return true;
        if (source instanceof HttpFiltersChain chain) {
            for (HttpFiltersSource s : chain.sources()) {
                if (hasFilter(s, prefix)) return true;
            }
        }
        return false;
    }

    /** The proxy's listeners: the TCP one, and the HTTP/3 and transparent QUIC ones on UDP when present. */
    private List<Map<String, Object>> listenerList() {
        InetSocketAddress[] addresses = server.listenerAddresses();
        boolean accepting = !server.refusesNewConnections();
        List<Map<String, Object>> list = new ArrayList<>();
        List<String> tcp = new ArrayList<>();
        if (server.reverseProxy != null && server.reverseProxy.rawTcp()) {
            tcp.add("tcp");
        } else if (server.socksServer) {
            tcp.addAll(List.of("socks5", "socks4"));
        } else {
            if (server.sslContextSource != null) tcp.add("tls");
            if (!server.http2CleartextOnly) tcp.add("http/1.1");
            if (server.sslContextSource != null && server.http2) tcp.add("h2");
            if (server.http2Cleartext) tcp.add("h2c");
            if (server.connectUdpTemplate != null) tcp.add("masque");
            if (server.socksDetection) tcp.addAll(List.of("socks5", "socks4"));
            if (server.transparent) tcp.add("transparent_tls");
        }
        if (server.acceptProxyProtocol) {
            tcp.add(server.proxyProtocolMode == org.microproxy.ProxyProtocolMode.OPTIONAL ? "proxy_protocol_optional" : "proxy_protocol");
        }
        list.add(listener(server.name, "tcp", addresses[0], tcp, accepting && server.acceptWorks()));
        if (addresses[1] != null) {
            List<String> h3 = new ArrayList<>(List.of("quic", "h3"));
            if (server.connectUdpTemplate != null) h3.add("masque");
            list.add(listener(server.name + "_http3", "udp", addresses[1], h3, accepting));
        }
        if (addresses[2] != null) {
            list.add(listener(server.name + "_transparent_quic", "udp", addresses[2], List.of("quic", "h3", "relay"),
                    accepting));
        }
        if (server.tunnel instanceof TunnelListener tunnels && tunnels.address() != null) {
            // A relay's tunnel port: agents upgrade there, with HTTP/1.1, to the tunnel protocol.
            List<String> protocols = new ArrayList<>();
            if (tunnels.tls()) protocols.add("tls");
            protocols.addAll(List.of("http/1.1", TunnelHandshake.UPGRADE_TOKEN));
            list.add(listener(server.name + "_tunnel", "tcp", tunnels.address(), protocols, tunnels.portAccepts()));
        }
        if (server.tunnel instanceof TunnelListener tunnels && tunnels.invertingProxy() != null
                && tunnels.invertingProxy().address() != null) {
            List<String> protocols = tunnels.tls() ? List.of("tls", "http/1.1", "h2") : List.of("http/1.1");
            list.add(listener(server.name + "_inverting_proxy", "tcp", tunnels.invertingProxy().address(), protocols,
                    tunnels.invertingProxy().portAccepts()));
        }
        return list;
    }

    private static Map<String, Object> listener(String name, String transport, InetSocketAddress address,
            List<String> protocols, boolean accepting) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("local_address", hostPort(address));
        m.put("transport", transport);
        m.put("protocols", protocols);
        m.put("accepting", accepting);
        return m;
    }

    private Reply listeners(Map<String, String> params) {
        List<Map<String, Object>> list = listenerList();
        if ("json".equals(params.get("format"))) return Reply.json(Map.of("listener_statuses", list));
        StringBuilder sb = new StringBuilder();
        for (Map<String, Object> l : list) {
            sb.append(l.get("name")).append("::").append(l.get("local_address")).append("::").append(l.get("transport"))
                    .append("::").append(String.join(",", castList(l.get("protocols"))))
                    .append((Boolean) l.get("accepting") ? "" : "::not_accepting").append('\n');
        }
        return Reply.text(200, sb.toString());
    }

    @SuppressWarnings("unchecked")
    private static List<String> castList(Object o) {
        return (List<String>) o;
    }

    /** The clusters with stats (the fixed ones when configured or used), with their stats, health and pool. */
    private List<Map<String, Object>> clusterList() {
        LiveSettings live = server.live();
        Map<String, Map<String, Object>> statsByCluster = new TreeMap<>();
        Map<String, Map<String, Object>> statsByProxy = new TreeMap<>(); // (those of the checks)
        for (Metric m : registry().metrics()) {
            String name = m.name();
            boolean ofProxy = name.startsWith(ChainedProxyHealth.STATS);
            if (!ofProxy && !name.startsWith("cluster.")) continue;
            int start = name.indexOf('.') + 1;
            int dot = name.indexOf('.', start);
            if (dot < 0) continue;
            Object value = switch (m) {
                case Counter c -> c.value();
                case Gauge g -> g.value();
                case Histogram h -> histogram(h.snapshot());
                default -> null;
            };
            (ofProxy ? statsByProxy : statsByCluster).computeIfAbsent(name.substring(start, dot), k -> new TreeMap<>()).put(name.substring(dot + 1), value);
        }
        // (A route cluster whose members change (strict DNS) or are checked is listed once, with its
        // members: with its stats, under its stats' name, if it has any.)
        Map<String, ClusterBalancer> listed = new java.util.LinkedHashMap<>();
        ClusterDns dns = server.clusterDns;
        java.util.Set<String> routes = new java.util.HashSet<>();
        if (live.routes != null) {
            for (ClusterBalancer b : live.routes.balancers()) {
                routes.add(TagExtractor.sanitize(b.cluster().name()));
                if (b.cluster().healthCheck() != null) listed.put(TagExtractor.sanitize(b.cluster().name()), b);
            }
        }
        if (dns != null) {
            for (ClusterDns.Target t : dns.targets()) listed.put(TagExtractor.sanitize(t.cluster.name()), t.balancer);
        }
        Map<String, ChainedProxyHealth.Checked> proxies = new java.util.LinkedHashMap<>();
        if (server.chainedProxyHealth != null) {
            for (ChainedProxyHealth.Checked p : server.chainedProxyHealth.proxies()) proxies.putIfAbsent(p.cluster, p);
        }
        List<Map<String, Object>> list = new ArrayList<>();
        java.util.Set<String> names = new java.util.HashSet<>();
        for (ProxyStats.Cluster known : server.stats.clusters()) {
            // (Its stats are kept by name. What has the name now may be another than what had it first.)
            ProxyStats.Cluster c = routes.contains(known.name()) ? new ProxyStats.Cluster(known.name(), ProxyStats.ROUTES)
                    : proxies.containsKey(known.name()) && !ProxyStats.HOST.equals(known.kind())
                            ? new ProxyStats.Cluster(known.name(), ProxyStats.CHAINED_PROXY) : known;
            Map<String, Object> stats = statsByCluster.getOrDefault(c.name(), Map.of());
            boolean configured = switch (c.kind()) {
                case ProxyStats.CACHE -> server.config.httpCache != null;
                case ProxyStats.REPLAY -> hasFilter(live.filtersSource, "org.microproxy.extras.ServerReplay");
                default -> true;
            };
            if (!configured && stats.values().stream().noneMatch(v -> v instanceof Long l && l != 0)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", c.name());
            m.put("type", c.kind());
            // (A cluster's own health is not tracked, only its members', and a checked chained proxy's: it is taken for healthy.)
            ChainedProxyHealth.Checked checked = ProxyStats.CHAINED_PROXY.equals(c.kind()) ? proxies.remove(c.name()) : null;
            health(m, checked);
            if (ProxyStats.CHAINED_PROXY.equals(c.kind())) {
                // (Another server with the same registry may have a cluster of this name: what only a cluster has is that one's.)
                stats = new TreeMap<>(stats);
                for (List<String> ofClusters : List.of(ClusterDns.METRICS, ClusterHealth.METRICS, RouteTable.METRICS)) {
                    stats.keySet().removeAll(ofClusters);
                }
                if (checked != null) stats.putAll(statsByProxy.getOrDefault(c.name(), Map.of()));
            }
            if (c.kind().equals(ProxyStats.DIRECT)) {
                PoolMetrics pool = server.getServerConnectionPoolMetrics();
                if (pool != null) {
                    Map<String, Object> p = new LinkedHashMap<>();
                    p.put("total_connections", pool.totalConnections());
                    p.put("active_connections", pool.activeConnections());
                    p.put("idle_connections", pool.idleConnections());
                    p.put("borrow", pool.borrowCount());
                    p.put("return", pool.returnCount());
                    p.put("eviction", pool.evictionCount());
                    p.put("validation_failure", pool.validationFailureCount());
                    m.put("connection_pool", p);
                }
            }
            breakers(m, breakerThresholds(c));
            ClusterBalancer b = ProxyStats.ROUTES.equals(c.kind()) ? listed.remove(c.name()) : null;
            if (b != null) members(m, b);
            m.put("stats", stats);
            list.add(m);
            names.add(c.name());
        }
        // (Those with no stats: the stats are off.)
        for (ClusterBalancer b : listed.values()) {
            String name = TagExtractor.sanitize(b.cluster().name());
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", name);
            m.put("type", ProxyStats.ROUTES);
            m.put("health_flags", "healthy");
            breakers(m, routeThresholds(name));
            members(m, b);
            m.put("stats", Map.of());
            list.add(m);
            names.add(name);
        }
        // (Checked proxies that nothing went through yet, and those whose name another has: a cluster's has no dot.)
        for (ChainedProxyHealth.Checked p : proxies.values()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", names.contains(p.cluster) || routes.contains(p.cluster) ? ChainedProxyHealth.STATS + p.cluster : p.cluster);
            m.put("type", ProxyStats.CHAINED_PROXY);
            health(m, p);
            breakers(m, breakerThresholds(new ProxyStats.Cluster(p.cluster, ProxyStats.CHAINED_PROXY)));
            m.put("stats", statsByProxy.getOrDefault(p.cluster, Map.of()));
            list.add(m);
        }
        return list;
    }

    /** The health in an entry {@code m}: what the checks of a chained proxy say, or healthy for null. */
    private static void health(Map<String, Object> m, ChainedProxyHealth.Checked checked) {
        m.put("health_flags", checked == null ? "healthy" : checked.flags());
        String failure = checked == null ? null : checked.lastFailure;
        if (failure != null) m.put("last_health_check_failure", failure);
    }

    /** The circuit breaker {@code thresholds} in a cluster's entry {@code m}; none if null. */
    private static void breakers(Map<String, Object> m, org.microproxy.CircuitBreakers.Thresholds thresholds) {
        if (thresholds == null) return;
        Map<String, Object> t = new LinkedHashMap<>();
        t.put("priority", "DEFAULT");
        t.put("max_connections", thresholds.maxConnections());
        t.put("max_pending_requests", thresholds.maxPendingRequests());
        t.put("max_requests", thresholds.maxRequests());
        t.put("max_retries", thresholds.maxRetries());
        m.put("circuit_breakers", Map.of("thresholds", List.of(t)));
    }

    /**
     * A route cluster's members, in its entry {@code m}, with their health when it is checked; and a
     * strict DNS cluster's discovery and last lookup failure.
     */
    private void members(Map<String, Object> m, ClusterBalancer b) {
        ClusterDns.Target t = server.clusterDns == null ? null : server.clusterDns.target(b.cluster().name());
        if (t != null) m.put("discovery", "strict_dns");
        List<Object> hosts = new ArrayList<>();
        for (ClusterBalancer.Member member : b.members()) {
            Map<String, Object> h = new LinkedHashMap<>();
            h.put("address", member.key());
            h.put("hostname", member.name() != null ? member.name() : member.mode().host());
            h.put("weight", member.weight());
            ClusterBalancer.Health health = member.health();
            if (health != null) {
                h.put("health_flags", health.flags());
                String failure = health.lastFailure;
                if (failure != null) h.put("last_health_check_failure", failure);
            }
            hosts.add(h);
        }
        m.put("host_statuses", hosts);
        if (t != null && t.lastError() != null) m.put("last_error", t.lastError());
    }

    /** A route cluster's own thresholds, as a whole, by its {@code name} as its stats have it; else the default. */
    private org.microproxy.CircuitBreakers.Thresholds routeThresholds(String name) {
        org.microproxy.CircuitBreakers breakers = server.circuitBreakers.config();
        for (Map.Entry<String, org.microproxy.CircuitBreakers.Thresholds> e : breakers.clusters().entrySet()) {
            if (TagExtractor.sanitize(e.getKey()).equalsIgnoreCase(name)) return e.getValue();
        }
        return breakers.thresholds();
    }

    /**
     * The circuit breaker thresholds of {@code c}'s upstreams: a server's or a chained proxy's own
     * when it has some, a route cluster's own as a whole, else the default; null for the cache and
     * replays, which have no upstream.
     */
    private org.microproxy.CircuitBreakers.Thresholds breakerThresholds(ProxyStats.Cluster c) {
        org.microproxy.CircuitBreakers breakers = server.circuitBreakers.config();
        if (c.kind().equals(ProxyStats.ROUTES)) return routeThresholds(c.name());
        Map<String, org.microproxy.CircuitBreakers.Thresholds> own = switch (c.kind()) {
            case ProxyStats.CACHE, ProxyStats.REPLAY -> null;
            case ProxyStats.HOST -> breakers.hosts();
            case ProxyStats.CHAINED_PROXY -> breakers.chainedProxies();
            default -> Map.of();
        };
        if (own == null) return null;
        for (Map.Entry<String, org.microproxy.CircuitBreakers.Thresholds> e : own.entrySet()) {
            // (The cluster's name is its host and port, an IPv6 literal without brackets, sanitized.)
            String key = e.getKey();
            int colon = key.lastIndexOf(':');
            String host = key.substring(0, colon);
            if (host.startsWith("[")) host = host.substring(1, host.length() - 1);
            String port = key.substring(colon + 1);
            String name = c.kind().equals(ProxyStats.HOST) ? TagExtractor.sanitize(
                    (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + port)
                    : TagExtractor.sanitize(host + "_" + port);
            if (name.equals(c.name())) return e.getValue();
        }
        return breakers.thresholds();
    }

    private static Map<String, Object> histogram(Histogram.Snapshot s) {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("count", s.count());
        if (s.count() > 0) {
            h.put("p50", Math.round(s.quantile(0.5) * 1000) / 1000.0);
            h.put("p99", Math.round(s.quantile(0.99) * 1000) / 1000.0);
        }
        return h;
    }

    /**
     * {@code s} on one line of the text output: a backslash and the control characters (a line
     * break among them) written as escapes ({@code \\}, {@code \n}, {@code \r}, {@code \t}, and a
     * backslash, {@code u} and four hex digits for the others), since what a server or a resolver
     * answered may be in it.
     */
    static String oneLine(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (Character.isISOControl(c) || c == '\u2028' || c == '\u2029') {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    private Reply clusters(Map<String, String> params) {
        List<Map<String, Object>> list = clusterList();
        if ("json".equals(params.get("format"))) return Reply.json(Map.of("cluster_statuses", list));
        StringBuilder sb = new StringBuilder();
        for (Map<String, Object> c : list) {
            String name = (String) c.get("name");
            sb.append(name).append("::type::").append(c.get("type")).append('\n');
            if (c.get("discovery") != null) sb.append(name).append("::discovery::").append(c.get("discovery")).append('\n');
            sb.append(name).append("::health_flags::").append(c.get("health_flags")).append('\n');
            if (c.get("last_health_check_failure") != null) {
                sb.append(name).append("::last_health_check_failure::")
                        .append(oneLine(String.valueOf(c.get("last_health_check_failure")))).append('\n');
            }
            if (c.get("circuit_breakers") instanceof Map<?, ?> breakers
                    && breakers.get("thresholds") instanceof List<?> thresholds) {
                for (Object t : thresholds) {
                    ((Map<?, ?>) t).forEach((k, v) -> {
                        if (!"priority".equals(k)) {
                            sb.append(name).append("::default_priority::").append(k).append("::").append(v).append('\n');
                        }
                    });
                }
            }
            if (c.get("host_statuses") instanceof List<?> hosts) {
                for (Object h : hosts) {
                    Map<?, ?> host = (Map<?, ?>) h;
                    sb.append(name).append("::").append(host.get("address")).append("::hostname::")
                            .append(host.get("hostname")).append('\n');
                    sb.append(name).append("::").append(host.get("address")).append("::weight::")
                            .append(host.get("weight")).append('\n');
                    if (host.get("health_flags") != null) {
                        sb.append(name).append("::").append(host.get("address")).append("::health_flags::")
                                .append(host.get("health_flags")).append('\n');
                    }
                    if (host.get("last_health_check_failure") != null) {
                        sb.append(name).append("::").append(host.get("address")).append("::last_health_check_failure::")
                                .append(oneLine(String.valueOf(host.get("last_health_check_failure")))).append('\n');
                    }
                }
            }
            if (c.get("last_error") != null) {
                sb.append(name).append("::last_error::").append(oneLine(String.valueOf(c.get("last_error")))).append('\n');
            }
            if (c.get("connection_pool") instanceof Map<?, ?> pool) {
                pool.forEach((k, v) -> sb.append(name).append("::connection_pool::").append(k).append("::").append(v)
                        .append('\n'));
            }
            if (c.get("stats") instanceof Map<?, ?> stats) {
                stats.forEach((k, v) -> {
                    if (v instanceof Long) sb.append(name).append("::").append(k).append("::").append(v).append('\n');
                });
            }
        }
        return Reply.text(200, sb.toString());
    }

    // ---------------------------------------------------------------------------------------
    // /tunnels
    // ---------------------------------------------------------------------------------------

    /**
     * A relay's connected agents, by backend (sorted), each backend's oldest first; none on a
     * proxy that is no relay. An agent's age is in seconds, to the millisecond.
     */
    private List<Map<String, Object>> tunnelList() {
        List<Map<String, Object>> backends = new ArrayList<>();
        TunnelRegistry registry = server.tunnels;
        if (registry == null) return backends;
        Instant now = Instant.now();
        Map<String, List<Map<String, Object>>> byBackend = new TreeMap<>();
        for (TunnelRegistry.Agent a : registry.snapshot()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("agent_id", a.agentId());
            if (a.instance() != null) m.put("instance", a.instance());
            m.put("remote_address", hostPort(a.remoteAddress()));
            m.put("connected_at", a.connectedAt().toString());
            m.put("age_seconds", Math.max(0, Duration.between(a.connectedAt(), now).toMillis()) / 1000.0);
            m.put("active_streams", a.activeStreams());
            m.put("requests", a.requests());
            m.put("going_away", a.goingAway());
            byBackend.computeIfAbsent(a.backend(), k -> new ArrayList<>()).add(m);
        }
        InvertingProxyExchanges inverting = registry.invertingProxy;
        if (inverting != null) {
            for (InvertingProxyExchanges.Seen a : inverting.snapshot()) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("agent_id", a.agentId());
                m.put("kind", "inverting-proxy");
                m.put("remote_address", hostPort(a.remoteAddress()));
                m.put("connected_at", a.since().toString());
                m.put("age_seconds", Math.max(0, Duration.between(a.since(), now).toMillis()) / 1000.0);
                m.put("active_streams", a.running());
                m.put("requests", a.requests());
                m.put("going_away", false);
                byBackend.computeIfAbsent(a.backend(), k -> new ArrayList<>()).add(m);
            }
        }
        byBackend.forEach((backend, agents) -> {
            Map<String, Object> b = new LinkedHashMap<>();
            b.put("name", backend);
            b.put("agents", agents);
            backends.add(b);
        });
        return backends;
    }

    private Reply tunnels(Map<String, String> params) {
        List<Map<String, Object>> list = tunnelList();
        if ("json".equals(params.get("format"))) return Reply.json(Map.of("backends", list));
        StringBuilder sb = new StringBuilder();
        for (Map<String, Object> b : list) {
            for (Object o : (List<?>) b.get("agents")) {
                Map<?, ?> a = (Map<?, ?>) o;
                sb.append(b.get("name")).append("::").append(a.get("agent_id")).append("::").append(a.get("remote_address"))
                        .append("::age_seconds=").append(a.get("age_seconds"))
                        .append("::active_streams=").append(a.get("active_streams"))
                        .append("::requests=").append(a.get("requests"))
                        .append(a.get("kind") != null ? "::kind=" + a.get("kind") : "")
                        .append(a.get("instance") != null ? "::instance=" + a.get("instance") : "")
                        .append((Boolean) a.get("going_away") ? "::going_away" : "").append('\n');
            }
        }
        return Reply.text(200, sb.toString());
    }

    /** {@code host:port}, an IPv6 host in brackets. */
    static String hostPort(InetSocketAddress address) {
        if (address == null) return null;
        InetAddress a = address.getAddress();
        String host = a == null ? address.getHostString() : a.getHostAddress();
        int scope = host.indexOf('%');
        if (scope >= 0) host = host.substring(0, scope);
        return (a instanceof Inet6Address ? "[" + host + "]" : host) + ":" + address.getPort();
    }
}

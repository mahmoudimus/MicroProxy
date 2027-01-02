package org.microproxy.impl;

import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.net.Inet6Address;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.locks.ReentrantLock;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.ClientHello;
import org.microproxy.FlowRecord;
import org.microproxy.HostNames;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.ResponseFlag;
import org.microproxy.ServerState;
import org.microproxy.cache.HttpCache;
import org.microproxy.stats.Counter;
import org.microproxy.stats.Gauge;
import org.microproxy.stats.Histogram;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.StatsSource;
import org.microproxy.stats.TagExtractor;

/**
 * The proxy's own metrics, with Envoy's names, resolved once from its {@link StatsRegistry} and
 * kept in fields: per listener ({@link HttpStats}, {@link ListenerStats}), per cluster ({@link
 * ClusterStats}, which server connections keep) and process-wide. The proxy counts at its own
 * call sites (a connection accepted or closed, an exchange started or ended, a server connected),
 * never through {@link org.microproxy.ActivityTracker}s.
 *
 * <p>With metrics off the registry is {@link StatsRegistry#NOOP}: every metric here does nothing
 * and {@link #enabled} is false, which guards the few call sites that would otherwise read a clock.
 * The per-protocol stats (HTTP/2 and HTTP/3 codecs, QUIC, SOCKS, MASQUE, tunnels, WebSockets, the
 * hooks) hang off this class the same way ({@link ProtocolStats}, {@link QuicStats}).
 */
final class ProxyStats {

    final StatsRegistry registry;
    /** Whether metrics are kept: false for {@link StatsRegistry#NOOP}, whose metrics do nothing. */
    final boolean enabled;
    /** {@code http.<prefix>.*}: the proxy's requests and client connections. */
    final HttpStats http;
    /** {@code listener.<address>.*}, once the listener is bound; until then (and without metrics) no-ops. */
    private volatile ListenerStats listener;
    /** {@code tls_inspector.*}: what the ClientHellos the proxy reads before deciding on a session offer. */
    final TlsInspectorStats tlsInspector;
    /** {@code proxy_proto.*}: the PROXY protocol headers clients' connections start with. */
    final ProxyProtocolStats proxyProtocol;
    final ClusterStats direct;
    final ClusterStats cache;
    final ClusterStats replay;
    /** {@code listener_manager.listener_stopped}: listeners closed. */
    final Counter listenerStopped;
    private final ClusterTable clusters;
    /** Which upstreams' circuit breakers are open, per cluster: what the clusters' {@code circuit_breakers.*} gauges read. */
    final UpstreamCircuitBreakers.OpenCounts breakersOpen = new UpstreamCircuitBreakers.OpenCounts();
    /** {@code http2.downstream.*} and {@code http2.upstream.*}. */
    final ProtocolStats.Http2Stats http2Downstream;
    final ProtocolStats.Http2Stats http2Upstream;
    /** {@code http3.downstream.*} and {@code http3.upstream.*}. */
    final ProtocolStats.Http3Stats http3Downstream;
    final ProtocolStats.Http3Stats http3Upstream;
    final ProtocolStats.QuicFlowStats transparentQuic;
    final ProtocolStats.SocksStats socks;
    final ProtocolStats.RequestDecompressorStats requestDecompressor;
    final ProtocolStats.MasqueStats masque;
    /** {@code destination.*}: refusals by the destination policy, and the operator allowances used. */
    final ProtocolStats.DestinationStats destination;
    /** {@code host.*}: requests that named another host than their connection reaches. */
    final ProtocolStats.HostStats host;
    /** {@code auth.*} and {@code credential.<name>.*}: clients that failed to authenticate, and the traffic of each credential. */
    final ProtocolStats.AuthStats auth;
    final ProtocolStats.CredentialStats credentials;
    final ProtocolStats.TunnelStats tunnel;
    /** {@code reverse_tunnel.<backend>.*}: a relay's or an agent's reverse tunnels, by backend. */
    final ProtocolStats.ReverseTunnels reverseTunnels;
    final ProtocolStats.WebSocketStats webSocket;
    final ProtocolStats.QuicMessageStats quicMessages;
    final ProtocolStats.Hooks hooks;
    /**
     * The {@link QuicStats} of each QUIC scope, made on first use by code that runs QUIC: plain
     * objects here, so that this class needs nothing of the optional {@code quic} module.
     */
    private final Map<String, Object> quicScopes = new ConcurrentHashMap<>();

    ProxyStats(StatsRegistry registry, String listenerName) {
        this(registry, listenerName, null, false);
    }

    /**
     * With {@code outliers}, the proxy's outlier detection, every cluster has the {@code
     * outlier_detection.*} stats; with {@code groups}, there are counters of what is refused for
     * {@link org.microproxy.Groups}.
     */
    ProxyStats(StatsRegistry registry, String listenerName, OutlierDetector outliers, boolean groups) {
        this.registry = registry;
        this.enabled = registry.enabled();
        this.http = new HttpStats(registry, TagExtractor.sanitize(listenerName));
        this.listener = new ListenerStats(StatsRegistry.NOOP, "-");
        this.tlsInspector = new TlsInspectorStats(registry);
        this.proxyProtocol = new ProxyProtocolStats(registry);
        this.direct = new ClusterStats(registry, "direct", breakersOpen, outliers);
        this.cache = new ClusterStats(registry, "cache");
        this.replay = new ClusterStats(registry, "replay");
        this.listenerStopped = registry.counter("listener_manager.listener_stopped", "Listeners closed");
        this.clusters = new ClusterTable(registry, breakersOpen, outliers);
        this.http2Downstream = new ProtocolStats.Http2Stats(registry, "downstream");
        this.http2Upstream = new ProtocolStats.Http2Stats(registry, "upstream");
        this.http3Downstream = new ProtocolStats.Http3Stats(registry, "downstream");
        this.http3Upstream = new ProtocolStats.Http3Stats(registry, "upstream");
        this.transparentQuic = new ProtocolStats.QuicFlowStats(registry, "quic_transparent");
        this.socks = new ProtocolStats.SocksStats(registry);
        this.requestDecompressor = new ProtocolStats.RequestDecompressorStats(registry);
        this.masque = new ProtocolStats.MasqueStats(registry);
        this.destination = new ProtocolStats.DestinationStats(registry, groups);
        this.host = new ProtocolStats.HostStats(registry, groups);
        this.auth = new ProtocolStats.AuthStats(registry);
        this.credentials = new ProtocolStats.CredentialStats(registry);
        this.tunnel = new ProtocolStats.TunnelStats(registry);
        this.reverseTunnels = new ProtocolStats.ReverseTunnels(registry);
        this.webSocket = new ProtocolStats.WebSocketStats(registry);
        this.quicMessages = new ProtocolStats.QuicMessageStats(registry);
        this.hooks = new ProtocolStats.Hooks(registry);
    }

    /** The object kept for QUIC scope {@code scope}, made by {@code make} the first time ({@link QuicStats#of}). */
    Object quicScope(String scope, java.util.function.Supplier<Object> make) {
        Object o = quicScopes.get(scope);
        return o != null ? o : quicScopes.computeIfAbsent(scope, k -> make.get());
    }

    /** What a cluster is: {@code direct}, {@code cache}, {@code replay}, a chained proxy, a server, or the overflow. */
    static final String DIRECT = "direct";
    static final String CACHE = "cache";
    static final String REPLAY = "replay";
    static final String CHAINED_PROXY = "chained_proxy";
    static final String HOST = "host";
    static final String ROUTES = "routes";
    static final String OVERFLOW = "overflow";

    /** A cluster with stats of its own, and what it is. */
    record Cluster(String name, String kind) {}

    /** The clusters with stats now, for the admin listener: the fixed ones, then those met so far, by name. */
    List<Cluster> clusters() {
        List<Cluster> all = new ArrayList<>(List.of(new Cluster(direct.name, DIRECT), new Cluster(cache.name, CACHE),
                new Cluster(replay.name, REPLAY)));
        all.addAll(clusters.list());
        return all;
    }

    /** {@code listener.<address>.*} of the listener bound at {@code address}. */
    void bound(InetSocketAddress address) {
        listener = new ListenerStats(registry, listenerAddress(address));
    }

    ListenerStats listener() {
        return listener;
    }

    /**
     * Envoy's name for a listener address: {@code 0.0.0.0_8080}, or {@code [__1]_8080} for IPv6
     * (whose colons a flat name cannot have).
     */
    static String listenerAddress(InetSocketAddress address) {
        String host;
        if (address.getAddress() == null) {
            host = TagExtractor.sanitize(address.getHostString());
        } else if (address.getAddress() instanceof Inet6Address v6) {
            String literal = v6.getHostAddress();
            int scope = literal.indexOf('%');
            if (scope >= 0) literal = literal.substring(0, scope);
            host = "[" + literal.replace(':', '_') + "]";
        } else {
            host = address.getAddress().getHostAddress();
        }
        return host + "_" + address.getPort();
    }

    /**
     * The cluster of a server connection through {@code proxy} (null or {@link
     * ChainedProxyAdapter#FALLBACK_TO_DIRECT_CONNECTION} for a direct one) to {@code hostAndPort}:
     * {@code direct}, the server ({@code host_port}) with {@link StatsRegistry#perHostClusters()},
     * or the chained proxy ({@code host_port} of its address), the host in the one spelling its
     * circuit breaker goes by ({@link HostNames}). Looked up once per connection, not
     * per request.
     */
    ClusterStats cluster(ChainedProxy proxy, String hostAndPort) {
        return cluster(proxy, hostAndPort, null);
    }

    /**
     * The cluster of what a request routed to the reverse proxy's cluster {@code routed} (null
     * for one routed to none) uses: that cluster, by its name, whatever endpoint or chained proxy
     * the request goes to; else as {@link #cluster(ChainedProxy, String)}. No cluster has one of
     * the fixed clusters' names ({@link org.microproxy.UpstreamCluster#RESERVED}).
     */
    ClusterStats cluster(ChainedProxy proxy, String hostAndPort, String routed) {
        if (routed != null) return routes(routed);
        return upstreamCluster(proxy, hostAndPort);
    }

    /** {@code cluster.<name>.*} of the reverse proxy's cluster {@code name}. */
    ClusterStats routes(String name) {
        if (!enabled) return direct;
        return clusters.get(TagExtractor.sanitize(name), ROUTES);
    }

    private ClusterStats upstreamCluster(ChainedProxy proxy, String hostAndPort) {
        if (!enabled) return direct;
        if (proxy == null || proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION) {
            return registry.perHostClusters() && hostAndPort != null ? clusters.get(TagExtractor.sanitize(HostNames.ofAuthority(hostAndPort)), HOST)
                    : direct;
        }
        InetSocketAddress address = proxy.getChainedProxyAddress();
        if (address == null) return clusters.get("chained_proxy", CHAINED_PROXY);
        return clusters.get(chainedCluster(address), CHAINED_PROXY);
    }

    /** The name of the cluster of the chained proxy at {@code address}. */
    static String chainedCluster(InetSocketAddress address) {
        String host = HostNames.of(UpstreamCircuitBreakers.withoutZone(address.getHostString()));
        return TagExtractor.sanitize(host + "_" + address.getPort());
    }

    /**
     * {@code stats}, a cluster's looked up before (a connection's, say), as they are now: if LRU
     * has evicted them since ({@link StatsRegistry.Overflow#LRU}), those under the same name now,
     * registered again, so that what is counted in them is seen. Only the name recorded then is
     * used: no chained proxy's getter runs.
     */
    ClusterStats current(ClusterStats stats) {
        return stats.evicted ? clusters.get(stats.name, stats.kind) : stats;
    }

    /**
     * Registers the gauges and counters read from elsewhere: {@code server.*}, the shared pool's
     * ({@code connection_pool.*}), the cache's ({@code cache.*}) and those of every {@link
     * StatsSource} found among {@code filters}, such as the concurrency limiters' ({@code
     * concurrency_limit.*}), each under a prefix of its own ({@link #statsSourceNames}).
     */
    void registerServer(DefaultHttpProxyServer server, HttpCache httpCache, HttpFiltersSource filters) {
        if (!enabled) return;
        long started = System.nanoTime();
        MemoryMXBean memory = ManagementFactory.getMemoryMXBean();
        registry.gauge("server.uptime", "Seconds the proxy has been running",
                () -> (System.nanoTime() - started) / 1_000_000_000L);
        registry.gauge("server.live", "1 while the proxy is live, 0 once it drains or stops",
                () -> server.state() == ServerState.LIVE ? 1 : 0);
        registry.gauge("server.state", "0 live, 1 draining, 2 pre-initializing, 3 initializing, 4 stopped",
                () -> server.state().code());
        registry.gauge("listener_manager.total_listeners_active", "Listeners accepting connections",
                server::activeListeners);
        registry.gauge("listener_manager.total_listeners_draining", "Listeners accepting connections while the proxy drains",
                () -> server.state() == ServerState.DRAINING ? server.activeListeners() : 0);
        registry.gauge("server.concurrency", "Processors available to the JVM",
                () -> Runtime.getRuntime().availableProcessors());
        registry.gauge("server.memory_allocated", "Heap bytes in use", () -> memory.getHeapMemoryUsage().getUsed());
        registry.gauge("server.memory_heap_size", "Heap bytes committed", () -> memory.getHeapMemoryUsage().getCommitted());
        registry.gauge("server.total_connections", "Client connections open", server::getOpenConnectionCount);
        ListenerCertificates.registerStats(registry, listenerAddress(server.getListenAddress()), server.sslContextSource);
        if (server.pool != null) {
            SharedConnectionPool pool = server.pool;
            registry.gauge("connection_pool.total_connections", "Pooled server connections, leased or idle",
                    () -> pool.metrics().totalConnections());
            registry.gauge("connection_pool.active_connections", "Pooled server connections leased",
                    () -> pool.metrics().activeConnections());
            registry.gauge("connection_pool.idle_connections", "Pooled server connections idle",
                    () -> pool.metrics().idleConnections());
            registry.counter("connection_pool.borrow", "Leases granted", () -> pool.metrics().borrowCount());
            registry.counter("connection_pool.return", "Connections returned to the pool", () -> pool.metrics().returnCount());
            registry.counter("connection_pool.eviction", "Idle connections closed by the pool",
                    () -> pool.metrics().evictionCount());
            registry.counter("connection_pool.validation_failure", "Idle connections found closed when about to be reused",
                    () -> pool.metrics().validationFailureCount());
        }
        TimedLookups lookups = server.lookups;
        registry.counter("dns.query_attempt", "Name lookups begun for requests", lookups.attempts::sum);
        registry.counter("dns.query_success", "Name lookups that found an address", lookups.successes::sum);
        registry.counter("dns.query_failure", "Name lookups that found none", lookups.failures::sum);
        registry.counter("dns.query_timeout", "Name lookups without an answer in time", lookups.timeouts::sum);
        registry.counter("dns.rq_pending_overflow", "Requests refused as too many name lookups were in progress",
                lookups.overflows::sum);
        registry.gauge("dns.query_active", "Name lookups that run, those no request waits for any more included",
                lookups::running);
        registry.gauge("dns.query_pending", "Name lookups that wait for others to end", lookups::waiting);
        if (httpCache != null) {
            registry.counter("cache.hits", "Requests answered from the cache without revalidation",
                    () -> httpCache.stats().hits());
            registry.counter("cache.misses", "Cache lookups without a usable entry", () -> httpCache.stats().misses());
            registry.counter("cache.stores", "Responses stored", () -> httpCache.stats().stores());
            registry.counter("cache.revalidations", "Cached responses revalidated", () -> httpCache.stats().revalidations());
            registry.counter("cache.stale_served", "Stale responses served", () -> httpCache.stats().staleServed());
        }
        for (Map.Entry<StatsSource, String> source : statsSourceNames(filters)) {
            source.getKey().registerStats(registry, source.getValue());
        }
    }

    /**
     * The first parts of the names of the proxy's own stats, which no {@link StatsSource} may
     * take: its {@link StatsSource#statsPrefix()} would mix its stats with the proxy's, or fail
     * where both register a name as different kinds of metric.
     */
    static final java.util.Set<String> RESERVED_PREFIXES = java.util.Set.of("cache", "chained_proxy", "cluster", "config_reload", "connection_pool",
            "auth", "credential",
            "destination", "dns", "hooks", "host", "http", "http2", "http3", "listener", "listener_manager", "masque", "proxy_proto", "quic",
            "quic_transparent", "request_decompressor", "reverse_tunnel", "script", "server", "socks", "tls_inspector", "tunnel",
            "websocket",
            "overload");

    private static final java.util.regex.Pattern STATS_PREFIX =
            java.util.regex.Pattern.compile("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)*");

    /**
     * Checks the {@link StatsSource}s among {@code filters} before the proxy binds anything, when
     * it keeps metrics: {@link #registerServer} would otherwise fail on them after it has.
     *
     * @throws IllegalArgumentException as {@link #statsSourceNames}
     */
    void checkStatsSources(HttpFiltersSource filters) {
        if (enabled) statsSourceNames(filters);
    }

    /**
     * The {@link StatsSource}s among {@code filters}, in the order filters run, each with the
     * prefix its stats are registered under: its {@link StatsSource#statsPrefix()}, or when an
     * earlier source took that, the prefix with {@code _2}, {@code _3} and so on appended, the
     * first that no earlier source took (so {@code x}, {@code x} and {@code x_2} get {@code x},
     * {@code x_2} and {@code x_2_2}).
     *
     * @throws IllegalArgumentException if a prefix is null, is not letters, digits and {@code _}
     *     in parts separated by dots, or starts with a part of {@link #RESERVED_PREFIXES}
     */
    static List<Map.Entry<StatsSource, String>> statsSourceNames(HttpFiltersSource filters) {
        List<StatsSource> sources = new ArrayList<>();
        statsSources(filters, sources);
        List<Map.Entry<StatsSource, String>> named = new ArrayList<>(sources.size());
        java.util.Set<String> taken = new java.util.HashSet<>();
        for (StatsSource source : sources) {
            String prefix = source.statsPrefix();
            if (prefix == null || !STATS_PREFIX.matcher(prefix).matches()) {
                throw new IllegalArgumentException("not a stats prefix: " + (prefix == null ? "null" : "'" + prefix + "'")
                        + " (statsPrefix() of " + source.getClass().getName() + "; letters, digits and _, in parts"
                        + " separated by dots)");
            }
            String first = prefix.substring(0, prefix.indexOf('.') < 0 ? prefix.length() : prefix.indexOf('.'));
            if (RESERVED_PREFIXES.contains(first)) {
                throw new IllegalArgumentException("stats prefix '" + prefix + "' (statsPrefix() of "
                        + source.getClass().getName() + ") would mix its stats with the proxy's own " + first + ".*");
            }
            String name = prefix;
            for (int n = 2; !taken.add(name); n++) name = prefix + "_" + n;
            named.add(Map.entry(source, name));
        }
        return named;
    }

    /** The {@link StatsSource}s among {@code source}, in the order filters run. */
    private static void statsSources(HttpFiltersSource source, List<StatsSource> found) {
        if (source instanceof StatsSource stats) found.add(stats);
        if (source instanceof HttpFiltersChain chain) {
            for (HttpFiltersSource s : chain.sources()) statsSources(s, found);
        }
    }

    /** The response class of {@code status} (1 to 5), or 0 for none. */
    static int responseClass(int status) {
        int c = status / 100;
        return c >= 1 && c <= 5 ? c : 0;
    }

    // ---------------------------------------------------------------------------------------
    // http.<prefix>.*
    // ---------------------------------------------------------------------------------------

    /** {@code http.<prefix>.*}: requests and client connections, as Envoy's HTTP connection manager counts them. */
    /** Registers the counts of the proxy's {@link JwtAuthentication}. */
    JwtStats jwt() {
        return new JwtStats(registry, http.prefix + "jwt_authn.");
    }

    /** Counts of a reverse proxy's {@link JwtAuthentication}, named as Envoy's {@code jwt_authn}. */
    static final class JwtStats {
        private final StatsRegistry registry;
        private final String prefix;
        final Counter allowed;
        final Counter denied;
        final Counter corsPreflightBypassed;
        final Counter jwksFetchSuccess;
        final Counter jwksFetchFailed;
        final Counter cacheHit;
        final Counter cacheMiss;
        final Counter rateLimited;

        JwtStats(StatsRegistry registry, String prefix) {
            allowed = registry.counter(prefix + "allowed", "Requests with the token their route needs, or allowed without one");
            denied = registry.counter(prefix + "denied", "Requests refused for their token, or the lack of one");
            corsPreflightBypassed = registry.counter(prefix + "cors_preflight_bypassed", "CORS preflights that needed no token");
            jwksFetchSuccess = registry.counter(prefix + "jwks_fetch_success", "Key sets fetched");
            jwksFetchFailed = registry.counter(prefix + "jwks_fetch_failed", "Fetches of a key set that failed or gave no usable key");
            cacheHit = registry.counter(prefix + "jwt_cache_hit", "Tokens known to be genuine from before");
            cacheMiss = registry.counter(prefix + "jwt_cache_miss", "Tokens that had to be verified");
            rateLimited = registry.counter(prefix + "rate_limited", "Tokens not looked at, as they had to wait too long for their turn");
            this.registry = registry;
            this.prefix = prefix;
        }

        /** Has {@code seconds} read as the age of the keys fetched longest ago. */
        void jwksAge(java.util.function.LongSupplier seconds) {
            registry.gauge(prefix + "jwks_age_seconds", "Seconds since a provider's keys were last fetched, of the longest", seconds);
        }
    }

    static final class HttpStats {
        private static final ResponseFlag[] FLAGS = ResponseFlag.values();

        private final StatsRegistry registry;
        private final String prefix;
        final Counter rqTotal;
        final Gauge rqActive;
        /** {@code downstream_rq_<n>xx} by class; index 0 does nothing. */
        private final Counter[] rqClass = new Counter[6];
        final Histogram rqTime;
        final Counter rqHttp1;
        final Counter rqHttp2;
        final Counter rqHttp3;
        final Counter rqRxReset;
        final Counter rqTxReset;
        final Counter rqTooLarge;
        final Counter rqHeadTimeout;
        final Counter rqChunkedLength;
        // Epic #93's limits; counted by the tasks that enforce them.
        final Counter rqTimeout;
        final Counter rqIdleTimeout;
        final Counter rqMaxDurationReached;
        final Counter rqHeadersWithUnderscoresDropped;
        /** Tells of what that counts. */
        final HeaderNameRules.Notice underscores = new HeaderNameRules.Notice(System::nanoTime);
        final Counter rqHeadersWithUnderscoresRejected;
        final Counter rqTooManyHeaders;
        final Counter rqFailedPathNormalization;
        final Counter rqRedirectedWithNormalizedPath;
        final Counter rqLoopDetected;
        final Counter rqDirectResponse;
        final Counter rqTraceRefused;
        final Counter rqMaxForwardsAnswered;
        final Counter rqProtectedHeaderKept;
        final Counter rsProtectedHeaderKept;
        /** {@code downstream_rq_response_flag.<flag>}, by flag ordinal, made on first use. */
        private final AtomicReferenceArray<Counter> rqFlags = new AtomicReferenceArray<>(FLAGS.length);
        final Counter cxTotal;
        final Gauge cxActive;
        final Counter cxHttp1;
        final Counter cxHttp2;
        final Counter cxHttp3;
        final Counter cxSsl;
        final Counter cxDestroy;
        final Counter cxDestroyRemote;
        final Counter cxDestroyLocal;
        final Histogram cxLength;
        final Counter cxRxBytes;
        final Counter cxTxBytes;
        final Counter cxDrainClose;
        final Counter cxMaxRequestsReached;
        final Counter cxMaxDurationReached;
        /** Requests the overload manager's {@code stop_accepting_requests} answered {@code 503}. */
        final Counter rqOverloadClose;
        /** Requests refused because the memory of the clients' connections was used up. */
        final Counter rqMemoryOverflow;
        final Counter rqServerFilesOverflow;
        /** Bodies not held whole because the budget for all of them, or their client's or server's share, was used up. */
        final Counter heldBodyOverflow;
        /** Client connections the overload manager's {@code disable_http_keepalive} closed after a request. */
        final Counter cxOverloadDisableKeepalive;

        HttpStats(StatsRegistry registry, String name) {
            this.registry = registry;
            this.prefix = "http." + name + ".";
            rqTotal = registry.counter(prefix + "downstream_rq_total", "Requests from clients");
            rqActive = registry.gauge(prefix + "downstream_rq_active", "Requests from clients in progress");
            rqClass[0] = StatsRegistry.NOOP.counter("none");
            for (int c = 1; c <= 5; c++) {
                rqClass[c] = registry.counter(prefix + "downstream_rq_" + c + "xx", "Responses to clients by status class");
            }
            rqTime = registry.histogram(prefix + "downstream_rq_time",
                    "Milliseconds from a request's first byte to its response's last");
            rqHttp1 = registry.counter(prefix + "downstream_rq_http1_total", "HTTP/1 requests from clients");
            rqHttp2 = registry.counter(prefix + "downstream_rq_http2_total", "HTTP/2 requests from clients");
            rqHttp3 = registry.counter(prefix + "downstream_rq_http3_total", "HTTP/3 requests from clients");
            rqRxReset = registry.counter(prefix + "downstream_rq_rx_reset", "Requests the client reset");
            rqTxReset = registry.counter(prefix + "downstream_rq_tx_reset",
                    "Requests the proxy reset (or closed the connection of) after its response started");
            rqTooLarge = registry.counter(prefix + "downstream_rq_too_large", "Requests answered 413 by the proxy");
            rqHeadTimeout = registry.counter(prefix + "downstream_rq_head_timeout",
                    "HTTP/1 request heads that exceeded their total deadline");
            rqChunkedLength = registry.counter(prefix + "downstream_rq_chunked_length",
                    "HTTP/1.1 requests with both Transfer-Encoding and Content-Length, accepted with the Content-Length dropped");
            rqTimeout = registry.counter(prefix + "downstream_rq_timeout",
                    "Requests whose whole request did not arrive within request_timeout (408, or reset once the response started)");
            rqIdleTimeout = registry.counter(prefix + "downstream_rq_idle_timeout",
                    "HTTP/2 and HTTP/3 requests whose body stalled for stream_idle_timeout (408, or reset once the response started)");
            rqMaxDurationReached = registry.counter(prefix + "downstream_rq_max_duration_reached",
                    "Exchanges ended because they exceeded max_stream_duration");
            rqHeadersWithUnderscoresDropped = registry.counter(prefix + "downstream_rq_headers_with_underscores_dropped",
                    "Request headers removed because their names contain an underscore");
            rqHeadersWithUnderscoresRejected = registry.counter(prefix + "downstream_rq_headers_with_underscores_rejected",
                    "Requests answered 400 because a header name contains an underscore");
            rqTooManyHeaders = registry.counter(prefix + "downstream_rq_too_many_headers",
                    "Requests answered 431 because they have more than max_headers_count headers");
            rqFailedPathNormalization = registry.counter(prefix + "downstream_rq_failed_path_normalization",
                    "Requests answered 400 by path normalization");
            rqRedirectedWithNormalizedPath = registry.counter(prefix + "downstream_rq_redirected_with_normalized_path",
                    "Requests answered 307 with their path's escaped slashes unescaped");
            rqDirectResponse = registry.counter(prefix + "rq_direct_response",
                    "Requests a reverse proxy's route answered itself, with a redirect or a fixed response");
            rqLoopDetected = registry.counter(prefix + "downstream_rq_loop_detected",
                    "Requests answered 508 because their Via already named this proxy");
            rqTraceRefused = registry.counter(prefix + "downstream_rq_trace_refused",
                    "TRACE requests answered 405 because allow_trace is off");
            rqMaxForwardsAnswered = registry.counter(prefix + "downstream_rq_max_forwards_answered",
                    "TRACE and OPTIONS requests with Max-Forwards 0 that the proxy answered itself");
            rqProtectedHeaderKept = registry.counter(prefix + "downstream_rq_protected_header_kept",
                    "Connection tokens in requests that named a protected header, which was kept");
            rsProtectedHeaderKept = registry.counter(prefix + "downstream_rs_protected_header_kept",
                    "Connection tokens in responses that named a protected header, which was kept");
            cxTotal = registry.counter(prefix + "downstream_cx_total", "Client connections");
            cxActive = registry.gauge(prefix + "downstream_cx_active", "Client connections open");
            cxHttp1 = registry.counter(prefix + "downstream_cx_http1_total", "Client connections that carried HTTP/1");
            cxHttp2 = registry.counter(prefix + "downstream_cx_http2_total", "Client connections that carried HTTP/2");
            cxHttp3 = registry.counter(prefix + "downstream_cx_http3_total", "Client connections that carried HTTP/3");
            cxSsl = registry.counter(prefix + "downstream_cx_ssl_total", "Client connections that completed a TLS handshake");
            cxDestroy = registry.counter(prefix + "downstream_cx_destroy", "Client connections closed");
            cxDestroyRemote = registry.counter(prefix + "downstream_cx_destroy_remote", "Client connections the client closed");
            cxDestroyLocal = registry.counter(prefix + "downstream_cx_destroy_local", "Client connections the proxy closed");
            cxLength = registry.histogram(prefix + "downstream_cx_length_ms", "Milliseconds client connections were open");
            cxRxBytes = registry.counter(prefix + "downstream_cx_rx_bytes_total", "Bytes read from clients");
            cxTxBytes = registry.counter(prefix + "downstream_cx_tx_bytes_total", "Bytes written to clients");
            cxDrainClose = registry.counter(prefix + "downstream_cx_drain_close",
                    "Client connections drained: a response with Connection: close, or GOAWAY");
            cxMaxRequestsReached = registry.counter(prefix + "downstream_cx_max_requests_reached",
                    "Client connections closed after max_requests_per_connection requests");
            cxMaxDurationReached = registry.counter(prefix + "downstream_cx_max_duration_reached",
                    "Client connections closed after max_connection_duration");
            heldBodyOverflow = registry.counter(prefix + "held_body_overflow",
                    "Bodies there was no room to hold whole: max_held_body_bytes, or a client's or server's share of it, was used up");
            rqMemoryOverflow = registry.counter(prefix + "downstream_rq_memory_overflow",
                    "HTTP/2 and HTTP/3 requests refused unprocessed: the clients' connections, or this client's, held their share of memory");
            rqServerFilesOverflow = registry.counter(prefix + "downstream_rq_server_connection_overflow",
                    "Requests answered 503 as their client, or all clients, had as many connections to servers as there is room for");
            rqOverloadClose = registry.counter(prefix + "downstream_rq_overload_close",
                    "Requests answered 503 (OM) by the overload manager's stop_accepting_requests");
            cxOverloadDisableKeepalive = registry.counter(prefix + "downstream_cx_overload_disable_keepalive",
                    "Client connections closed after a request by the overload manager's disable_http_keepalive");
        }

        /** Counts a request whose exchange starts on a {@code kind} channel ({@code h1}, {@code h2} or {@code h3}). */
        void requestStarted(FlowRecord.Kind kind) {
            rqTotal.inc();
            rqActive.inc();
            protocol(kind).inc();
        }

        private Counter protocol(FlowRecord.Kind kind) {
            return kind == FlowRecord.Kind.HTTP2 ? rqHttp2 : kind == FlowRecord.Kind.HTTP3 ? rqHttp3 : rqHttp1;
        }

        /**
         * Counts the end of an exchange: the class of {@code status} (0 for no response), its time
         * ({@code nanos}, negative if unknown), and for a response of 400 or more, or none, each of
         * its response flags ({@code flagBits}, one bit per ordinal).
         *
         * @param started whether {@link #requestStarted} counted it (else it is counted now, as a
         *     request a transport answered itself)
         */
        void requestEnded(FlowRecord.Kind kind, boolean started, int status, long nanos, long flagBits) {
            if (!started) {
                rqTotal.inc();
                protocol(kind).inc();
            }
            rqClass[responseClass(status)].inc();
            if (nanos >= 0) rqTime.recordNanos(nanos);
            if (status >= 400 || status == 0) {
                for (int i = 0; flagBits != 0 && i < FLAGS.length; i++, flagBits >>>= 1) {
                    if ((flagBits & 1) != 0) flag(i).inc();
                }
            }
            // Last: a request no longer active has been counted in full.
            if (started) rqActive.dec();
        }

        /** {@code downstream_rq_response_flag.<flag>} of flag {@code ordinal}, made on first use. */
        Counter flag(int ordinal) {
            Counter c = rqFlags.get(ordinal);
            if (c == null) {
                c = registry.counter(prefix + "downstream_rq_response_flag." + FLAGS[ordinal].code(),
                        "Requests that ended with a 4xx or 5xx response, or none, by response flag");
                if (!rqFlags.compareAndSet(ordinal, null, c)) c = rqFlags.get(ordinal);
            }
            return c;
        }
    }

    // ---------------------------------------------------------------------------------------
    // listener.<address>.*
    // ---------------------------------------------------------------------------------------

    /** {@code listener.<address>.*}: the TCP listener's connections and TLS handshakes. */
    static final class ListenerStats {
        final Counter cxTotal;
        final Gauge cxActive;
        final Gauge preCxActive;
        final Counter cxDestroy;
        final Counter sslHandshake;
        final Counter sslConnectionError;
        /** Connections closed as accepted, over {@code global_downstream_max_connections}. */
        final Counter cxOverflow;
        /** Connections closed as accepted, over {@code max_connections_per_client}. */
        final Counter cxOverflowPerClient;
        /** Failures to accept a connection, as with no file descriptor left ({@link AcceptLoop}). */
        final Counter acceptFailed;
        /** Idle connections of clients without a login whose place went to another client. */
        final Counter cxEvicted;
        /** First datagrams of HTTP/3 clients dropped: too many handshakes under way, from their address or in all. */
        final Counter quicHandshakesDropped;
        /** Connections closed as accepted by the overload manager's {@code reject_incoming_connections}. */
        final Counter cxOverloadReject;

        ListenerStats(StatsRegistry registry, String address) {
            String p = "listener." + address + ".";
            cxTotal = registry.counter(p + "downstream_cx_total", "Connections accepted");
            cxActive = registry.gauge(p + "downstream_cx_active", "Connections open");
            preCxActive = registry.gauge(p + "downstream_pre_cx_active",
                    "Connections still being inspected (PROXY header, TLS handshake, protocol detection)");
            cxDestroy = registry.counter(p + "downstream_cx_destroy", "Connections closed");
            sslHandshake = registry.counter(p + "ssl.handshake", "TLS handshakes with clients that succeeded");
            sslConnectionError = registry.counter(p + "ssl.connection_error", "TLS handshakes with clients that failed");
            cxOverflow = registry.counter(p + "downstream_cx_overflow",
                    "Connections closed as accepted: the proxy held global_downstream_max_connections already");
            cxOverflowPerClient = registry.counter(p + "downstream_cx_overflow_per_client",
                    "Connections closed as accepted: their client held max_connections_per_client already");
            acceptFailed = registry.counter(p + "accept_failed", "Failures to accept a connection, on any port of the proxy");
            cxEvicted = registry.counter(p + "downstream_cx_evicted",
                    "Idle connections of clients without a login, closed for another client's with no place left");
            quicHandshakesDropped = registry.counter(p + "downstream_quic_handshakes_dropped",
                    "First datagrams of HTTP/3 clients dropped: too many QUIC handshakes were under way");
            cxOverloadReject = registry.counter(p + "downstream_cx_overload_reject",
                    "Connections closed as accepted by the overload manager's reject_incoming_connections");
        }
    }

    /** {@code tls_inspector.*}: the ClientHellos the proxy reads to decide on a session. */
    static final class TlsInspectorStats {
        final Counter tlsFound;
        final Counter tlsNotFound;
        final Counter sniFound;
        final Counter sniNotFound;
        final Counter alpnFound;
        final Counter alpnNotFound;
        final Counter clientHelloTooLarge;

        TlsInspectorStats(StatsRegistry registry) {
            tlsFound = registry.counter("tls_inspector.tls_found", "Connections that started with a TLS ClientHello");
            tlsNotFound = registry.counter("tls_inspector.tls_not_found", "Connections that did not start with TLS");
            sniFound = registry.counter("tls_inspector.sni_found", "ClientHellos with a server name");
            sniNotFound = registry.counter("tls_inspector.sni_not_found", "ClientHellos without a server name");
            alpnFound = registry.counter("tls_inspector.alpn_found", "ClientHellos with ALPN protocols");
            alpnNotFound = registry.counter("tls_inspector.alpn_not_found", "ClientHellos without ALPN protocols");
            clientHelloTooLarge = registry.counter("tls_inspector.client_hello_too_large", "ClientHellos too large to read");
        }

        /** Counts what a client's first bytes turned out to be: {@code hello}, or not TLS ({@code tooLarge} if it was). */
        void inspected(ClientHello hello, boolean tooLarge) {
            if (hello == null) {
                (tooLarge ? clientHelloTooLarge : tlsNotFound).inc();
                return;
            }
            tlsFound.inc();
            (hello.sni() != null ? sniFound : sniNotFound).inc();
            (hello.alpnProtocols().isEmpty() ? alpnNotFound : alpnFound).inc();
        }
    }

    /** {@code proxy_proto.*}: the PROXY protocol headers read, as Envoy's PROXY protocol listener filter counts them. */
    static final class ProxyProtocolStats {
        final Counter v1Found;
        final Counter v2Found;
        final Counter v1Error;
        final Counter v2Error;
        final Counter notFoundAllowed;
        final Counter notFoundDisallowed;
        final Counter untrustedSource;

        ProxyProtocolStats(StatsRegistry registry) {
            v1Found = registry.counter("proxy_proto.v1.found", "PROXY protocol v1 headers read");
            v2Found = registry.counter("proxy_proto.v2.found", "PROXY protocol v2 headers read");
            v1Error = registry.counter("proxy_proto.v1.error", "Malformed or incomplete PROXY protocol v1 headers");
            v2Error = registry.counter("proxy_proto.v2.error", "Malformed or incomplete PROXY protocol v2 headers");
            notFoundAllowed = registry.counter("proxy_proto.not_found_allowed",
                    "Connections served without a PROXY protocol header (optional mode)");
            notFoundDisallowed = registry.counter("proxy_proto.not_found_disallowed",
                    "Connections closed for want of a PROXY protocol header");
            untrustedSource = registry.counter("proxy_proto.untrusted_source",
                    "Connections closed for a PROXY protocol header (or, when required, any) from a peer not trusted");
        }
    }

    // ---------------------------------------------------------------------------------------
    // cluster.<name>.*
    // ---------------------------------------------------------------------------------------

    /** {@code cluster.<name>.*}: connections and requests to one cluster (a route, or a server). */
    static final class ClusterStats {
        /** Counts nothing: the cluster of connections not (yet) counted, and of every one without metrics. */
        static final ClusterStats NOOP = new ClusterStats(StatsRegistry.NOOP, "-");

        final String name;
        final boolean enabled;
        final Counter cxTotal;
        final Gauge cxActive;
        final Counter cxConnectFail;
        final Counter cxConnectTimeout;
        /** Connections made to another address of a name than the resolver's first. */
        final Counter cxOtherAddress;
        final Histogram cxConnectMs;
        final Counter cxHttp1;
        final Counter cxHttp2;
        final Counter cxHttp3;
        final Counter cxDestroy;
        final Counter cxDestroyLocal;
        final Counter cxDestroyRemote;
        final Histogram cxLength;
        final Counter cxPoolOverflow;
        // Epic #93's upstream connection limits; counted by the task that enforces them.
        final Counter cxMaxRequests;
        final Counter cxMaxDurationReached;
        /** Connections refused by the upstream's {@code max_connections} circuit breaker. */
        final Counter cxOverflow;
        /** Requests refused by the upstream's {@code max_pending_requests} or {@code max_requests} breaker. */
        final Counter rqPendingOverflow;
        /** Retries refused by the upstream's {@code max_retries} breaker. */
        final Counter rqRetryOverflow;
        final Counter rqTotal;
        final Gauge rqActive;
        private final Counter[] rqClass = new Counter[6];
        final Histogram rqTime;
        final Counter rqRetry;
        /** Retried requests whose last attempt got a response the retry policy let through. */
        final Counter rqRetrySuccess;
        /** Requests the retry policy would have retried again, with no retry left ({@code URX}). */
        final Counter rqRetryLimitExceeded;
        /** Attempts whose response head did not come within the retry policy's per-try timeout. */
        final Counter rqPerTryTimeout;
        final Counter rqTimeout;
        final Counter rqRxReset;
        final Counter sslHandshake;
        final Counter sslConnectionError;
        final Counter sslRetryWithoutSni;
        final Counter cxRxBytes;
        final Counter cxTxBytes;
        final Counter backoffEngaged;
        final Counter failover;
        final Gauge backoffActive;
        /** {@code outlier_detection.*}: the proxy's outlier detection about the cluster's upstreams (no-ops without one). */
        final OutlierStats outlier;
        /** What the cluster is ({@link #CHAINED_PROXY}, {@link #HOST}), for the admin listener; null for the fixed ones. */
        volatile String kind;
        /** When it was last handed out, for {@link StatsRegistry.Overflow#LRU}. */
        volatile long lastUsed = System.nanoTime();
        /** Whether LRU has evicted it: its metrics are no longer registered ({@link ProxyStats#current}). */
        volatile boolean evicted;
        private final List<String> names = new ArrayList<>();
        private final StatsRegistry registry;

        ClusterStats(StatsRegistry registry, String name) {
            this(registry, name, null);
        }

        /**
         * With {@code breakersOpen}, the cluster has the {@code circuit_breakers.default.*_open}
         * gauges, 1 while any of its upstreams has that breaker open.
         */
        ClusterStats(StatsRegistry registry, String name, UpstreamCircuitBreakers.OpenCounts breakersOpen) {
            this(registry, name, breakersOpen, null);
        }

        /** With {@code outliers}, the proxy's outlier detection, the cluster has the {@code outlier_detection.*} stats too. */
        ClusterStats(StatsRegistry registry, String name, UpstreamCircuitBreakers.OpenCounts breakersOpen,
                OutlierDetector outliers) {
            this.registry = registry;
            this.name = name;
            this.enabled = registry.enabled();
            String p = "cluster." + name + ".";
            cxTotal = counter(p + "upstream_cx_total", "Connections made to the cluster");
            cxActive = gauge(p + "upstream_cx_active", "Connections to the cluster open");
            cxConnectFail = counter(p + "upstream_cx_connect_fail", "Connection attempts that failed");
            cxConnectTimeout = counter(p + "upstream_cx_connect_timeout", "Connection attempts that timed out");
            cxOtherAddress = counter(p + "upstream_cx_other_address",
                    "Connections made to another address of the name than its first");
            cxConnectMs = histogram(p + "upstream_cx_connect_ms", "Milliseconds to connect");
            cxHttp1 = counter(p + "upstream_cx_http1_total", "Connections that carried HTTP/1");
            cxHttp2 = counter(p + "upstream_cx_http2_total", "Connections that carried HTTP/2");
            cxHttp3 = counter(p + "upstream_cx_http3_total", "Connections that carried HTTP/3");
            cxDestroy = counter(p + "upstream_cx_destroy", "Connections closed");
            cxDestroyLocal = counter(p + "upstream_cx_destroy_local", "Connections the proxy closed");
            cxDestroyRemote = counter(p + "upstream_cx_destroy_remote", "Connections the server closed");
            cxLength = histogram(p + "upstream_cx_length_ms", "Milliseconds connections were open");
            cxPoolOverflow = counter(p + "upstream_cx_pool_overflow", "Requests refused for want of a pooled connection");
            cxMaxRequests = counter(p + "upstream_cx_max_requests",
                    "Connections retired after the upstream max_requests_per_connection requests");
            cxMaxDurationReached = counter(p + "upstream_cx_max_duration_reached",
                    "Connections retired after the upstream max_connection_duration");
            cxOverflow = counter(p + "upstream_cx_overflow", "Connections refused by the max_connections circuit breaker");
            rqPendingOverflow = counter(p + "upstream_rq_pending_overflow",
                    "Requests refused by the max_pending_requests or max_requests circuit breaker");
            rqRetryOverflow = counter(p + "upstream_rq_retry_overflow", "Retries refused by the max_retries circuit breaker");
            if (breakersOpen != null && registry.enabled()) {
                for (UpstreamCircuitBreakers.Resource r : UpstreamCircuitBreakers.Resource.values()) {
                    names.add(p + "circuit_breakers.default." + r.gauge);
                    registry.gauge(p + "circuit_breakers.default." + r.gauge,
                            "1 while an upstream of the cluster has its " + r.threshold + " circuit breaker open",
                            () -> breakersOpen.open(name, r) > 0 ? 1 : 0);
                }
            }
            rqTotal = counter(p + "upstream_rq_total", "Requests sent to the cluster");
            rqActive = gauge(p + "upstream_rq_active", "Requests to the cluster in progress");
            rqClass[0] = StatsRegistry.NOOP.counter("none");
            for (int c = 1; c <= 5; c++) {
                rqClass[c] = counter(p + "upstream_rq_" + c + "xx", "Responses from the cluster by status class");
            }
            rqTime = histogram(p + "upstream_rq_time", "Milliseconds from sending a request to the end of its response");
            rqRetry = counter(p + "upstream_rq_retry",
                    "Requests sent again: after a stale connection, or by the retry policy");
            rqRetrySuccess = counter(p + "upstream_rq_retry_success",
                    "Retried requests whose last attempt got a response the retry policy let through");
            rqRetryLimitExceeded = counter(p + "upstream_rq_retry_limit_exceeded",
                    "Requests the retry policy would have retried again, with no retry left");
            rqPerTryTimeout = counter(p + "upstream_rq_per_try_timeout",
                    "Attempts whose response head did not come within the retry policy's per-try timeout");
            rqTimeout = counter(p + "upstream_rq_timeout", "Requests whose response did not come in time");
            rqRxReset = counter(p + "upstream_rq_rx_reset", "Requests the server reset or closed the connection of");
            sslHandshake = counter(p + "ssl.handshake", "TLS handshakes with the cluster that succeeded");
            sslConnectionError = counter(p + "ssl.connection_error", "TLS handshakes with the cluster that failed");
            sslRetryWithoutSni = counter(p + "ssl.retry_without_sni",
                    "TLS handshakes tried again without SNI after the server's unrecognized_name alert");
            cxRxBytes = counter(p + "upstream_cx_rx_bytes_total", "Bytes read from the cluster (decrypted, over TLS)");
            cxTxBytes = counter(p + "upstream_cx_tx_bytes_total", "Bytes written to the cluster (before encryption, over TLS)");
            backoffEngaged = counter(p + "backoff_engaged", "Waits before trying the cluster after earlier attempts failed");
            failover = counter(p + "failover", "Connection attempts that failed and moved on to the route's next choice");
            backoffActive = gauge(p + "backoff_active", "Requests waiting before they try the cluster (backing off)");
            outlier = outliers == null ? OutlierStats.NOOP : new OutlierStats(this, p + "outlier_detection.", outliers);
        }

        private Counter counter(String name, String help) {
            names.add(name);
            return registry.counter(name, help);
        }

        private Gauge gauge(String name, String help) {
            names.add(name);
            return registry.gauge(name, help);
        }

        private Histogram histogram(String name, String help) {
            names.add(name);
            return registry.histogram(name, help);
        }

        /** Forgets this cluster's metrics (evicted under {@link StatsRegistry.Overflow#LRU}). */
        void unregister() {
            for (String n : names) registry.remove(n);
        }

        /** Counts a connection made: {@code connectNanos} long, or -1 when the time is not known. */
        void connected(long connectNanos) {
            cxTotal.inc();
            cxActive.inc();
            if (connectNanos >= 0) cxConnectMs.recordNanos(connectNanos);
        }

        /** Counts a connection attempt that failed with {@code e}. */
        void connectFailed(Throwable e) {
            cxConnectFail.inc();
            for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
                if (t instanceof java.net.SocketTimeoutException) {
                    cxConnectTimeout.inc();
                    return;
                }
            }
        }

        /** Counts a connection closed after {@code nanos}, by the server ({@code remote}) or the proxy. */
        void closed(long nanos, boolean remote) {
            cxActive.dec();
            cxDestroy.inc();
            (remote ? cxDestroyRemote : cxDestroyLocal).inc();
            if (nanos >= 0) cxLength.recordNanos(nanos);
        }

        /** A request is in progress; it counts in the total once {@linkplain #requestSent sent}. */
        void requestStarted() {
            rqActive.inc();
        }

        /** Counts a request sent, or tried to: once, before it {@linkplain #requestEnded ends}. */
        void requestSent() {
            rqTotal.inc();
        }

        /** The request in progress was not sent on this connection after all: it counts as none. */
        void requestNotSent() {
            rqActive.dec();
        }

        /** Counts the end of a request: the server's {@code status} (0 for none), after {@code nanos} (-1 if not known). */
        void requestEnded(int status, long nanos) {
            rqClass[responseClass(status)].inc();
            if (nanos >= 0) rqTime.recordNanos(nanos);
            rqActive.dec();
        }

        /** Counts a request answered without a server connection (from the cache, or a recording). */
        void answered(int status, long nanos) {
            rqTotal.inc();
            rqClass[responseClass(status)].inc();
            if (nanos >= 0) rqTime.recordNanos(nanos);
        }
    }

    /**
     * A cluster's {@code outlier_detection.*} stats, under Envoy's names: what the proxy's outlier
     * detection found and did about the cluster's upstreams.
     */
    static final class OutlierStats implements OutlierDetector.Counters {
        /** Counts nothing: the clusters of a proxy without outlier detection. */
        static final OutlierStats NOOP = new OutlierStats();

        final Counter ejectionsEnforcedTotal;
        final Counter ejectionsOverflow;
        /** Envoy's deprecated count of {@code consecutive_5xx} detections. */
        final Counter ejectionsConsecutive5xx;
        private final Counter proxyChecks;
        private final Counter proxyChecksFailed;
        private final Counter[] detected = new Counter[OutlierDetector.Type.values().length];
        private final Counter[] enforced = new Counter[OutlierDetector.Type.values().length];

        private OutlierStats() {
            Counter none = StatsRegistry.NOOP.counter("none");
            ejectionsEnforcedTotal = none;
            ejectionsOverflow = none;
            ejectionsConsecutive5xx = none;
            proxyChecks = none;
            proxyChecksFailed = none;
            java.util.Arrays.fill(detected, none);
            java.util.Arrays.fill(enforced, none);
        }

        /** The stats named {@code prefix}{@code *} of {@code cluster}, whose {@code ejections_active} {@code outliers} reads. */
        OutlierStats(ClusterStats cluster, String prefix, OutlierDetector outliers) {
            ejectionsEnforcedTotal = cluster.counter(prefix + "ejections_enforced_total",
                    "Upstreams of the cluster ejected by outlier detection");
            ejectionsOverflow = cluster.counter(prefix + "ejections_overflow",
                    "Ejections not made because max_ejection_percent of the routes were ejected");
            ejectionsConsecutive5xx = cluster.counter(prefix + "ejections_consecutive_5xx",
                    "Consecutive 5xx detections (deprecated in Envoy: ejections_detected_consecutive_5xx)");
            proxyChecks = cluster.counter(prefix + "proxy_checks",
                    "Times the chained proxy was asked whether it answers, after a request failed through it");
            proxyChecksFailed = cluster.counter(prefix + "proxy_checks_failed", "Those it did not answer");
            for (OutlierDetector.Type type : OutlierDetector.Type.values()) {
                detected[type.ordinal()] = cluster.counter(prefix + "ejections_detected_" + type.statName,
                        "Upstreams of the cluster found to be outliers by " + type.statName + ", ejected or not");
                enforced[type.ordinal()] = cluster.counter(prefix + "ejections_enforced_" + type.statName,
                        "Upstreams of the cluster ejected for " + type.statName);
            }
            if (cluster.registry.enabled()) {
                String name = cluster.name;
                cluster.names.add(prefix + "ejections_active");
                cluster.registry.gauge(prefix + "ejections_active", "Upstreams of the cluster ejected now",
                        () -> outliers.active(name));
            }
        }

        @Override
        public void checked(boolean answered) {
            proxyChecks.inc();
            if (!answered) proxyChecksFailed.inc();
        }

        @Override
        public void detected(OutlierDetector.Type type) {
            detected[type.ordinal()].inc();
            if (type == OutlierDetector.Type.CONSECUTIVE_5XX) ejectionsConsecutive5xx.inc();
        }

        @Override
        public void enforced(OutlierDetector.Type type) {
            ejectionsEnforcedTotal.inc();
            enforced[type.ordinal()].inc();
        }

        @Override
        public void overflow() {
            ejectionsOverflow.inc();
        }
    }

    /**
     * The clusters other than {@code direct}, {@code cache} and {@code replay}: at most {@link
     * StatsRegistry#maxClusters()} besides the reverse proxy's clusters ({@link #ROUTES}, which
     * the configuration bounds and which are never evicted), past which new ones share {@code
     * other} or evict the least recently used. Lookups of a known cluster take no lock.
     */
    static final class ClusterTable {
        private final StatsRegistry registry;
        private final UpstreamCircuitBreakers.OpenCounts breakersOpen;
        /** The proxy's outlier detection, or null without one. */
        private final OutlierDetector outliers;
        private final Map<String, ClusterStats> clusters = new ConcurrentHashMap<>();
        private final ReentrantLock lock = new ReentrantLock();
        private volatile ClusterStats other;

        ClusterTable(StatsRegistry registry, UpstreamCircuitBreakers.OpenCounts breakersOpen) {
            this(registry, breakersOpen, null);
        }

        ClusterTable(StatsRegistry registry, UpstreamCircuitBreakers.OpenCounts breakersOpen, OutlierDetector outliers) {
            this.outliers = outliers;
            this.registry = registry;
            this.breakersOpen = breakersOpen;
        }

        ClusterStats get(String name, String kind) {
            ClusterStats c = clusters.get(name);
            if (c != null) {
                c.lastUsed = System.nanoTime();
                return c;
            }
            lock.lock();
            try {
                c = clusters.get(name);
                if (c != null) return c;
                if (!ROUTES.equals(kind) && bounded() >= registry.maxClusters()) {
                    if (registry.clusterOverflow() == StatsRegistry.Overflow.OTHER) return other();
                    evictLeastRecentlyUsed();
                }
                c = new ClusterStats(registry, name, breakersOpen, outliers);
                c.kind = kind;
                clusters.put(name, c);
                return c;
            } finally {
                lock.unlock();
            }
        }

        /** The clusters the cap counts: all but the reverse proxy's. Called under the lock. */
        private int bounded() {
            int n = 0;
            for (ClusterStats c : clusters.values()) {
                if (!ROUTES.equals(c.kind)) n++;
            }
            return n;
        }

        private ClusterStats other() {
            ClusterStats o = other;
            if (o == null) {
                o = new ClusterStats(registry, StatsRegistry.OTHER_CLUSTER, breakersOpen, outliers);
                other = o;
            }
            return o;
        }

        private void evictLeastRecentlyUsed() {
            ClusterStats oldest = null;
            for (ClusterStats c : clusters.values()) {
                if (ROUTES.equals(c.kind)) continue;
                if (oldest == null || c.lastUsed - oldest.lastUsed < 0) oldest = c;
            }
            if (oldest != null && clusters.remove(oldest.name, oldest)) {
                oldest.evicted = true;
                oldest.unregister();
            }
        }

        /** The clusters with stats of their own now, and {@code other} once used, sorted by name. */
        List<Cluster> list() {
            List<Cluster> all = new ArrayList<>();
            for (ClusterStats c : clusters.values()) all.add(new Cluster(c.name, c.kind));
            all.sort(java.util.Comparator.comparing(Cluster::name));
            if (other != null) all.add(new Cluster(StatsRegistry.OTHER_CLUSTER, OVERFLOW));
            return all;
        }

        /** The clusters with stats of their own now, for tests. */
        int size() {
            return clusters.size();
        }
    }
}

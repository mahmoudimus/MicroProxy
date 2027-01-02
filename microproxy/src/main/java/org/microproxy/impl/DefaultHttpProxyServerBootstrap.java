package org.microproxy.impl;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import org.microproxy.ActivityTracker;
import org.microproxy.AgentOptions;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyManager;
import org.microproxy.CircuitBreakers;
import org.microproxy.DefaultHostResolver;
import org.microproxy.DestinationPolicy;
import org.microproxy.DrainStrategy;
import org.microproxy.FailureResponder;
import org.microproxy.HeadersWithUnderscoresAction;
import org.microproxy.Http1PolicyBuilder;
import org.microproxy.ProtocolPolicy;
import org.microproxy.FlowTracer;
import org.microproxy.HostResolver;
import org.microproxy.Http2Options;
import org.microproxy.Http3Options;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.HttpFiltersSourceAdapter;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MitmManager;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.ProxyProtocolMode;
import org.microproxy.RelayOptions;
import org.microproxy.RequestDecompression;
import org.microproxy.RetryBackoff;
import org.microproxy.RetryPolicy;
import org.microproxy.ReverseProxyMode;
import org.microproxy.ScriptCallObserver;
import org.microproxy.NoProxyRules;
import org.microproxy.OutlierDetection;
import org.microproxy.PathWithEscapedSlashesAction;
import org.microproxy.ServerConnectionPoolType;
import org.microproxy.UpstreamProxyManager;
import org.microproxy.SslContextSource;
import org.microproxy.cache.DiskCacheStore;
import org.microproxy.contentviews.ContentViews;
import org.microproxy.contentviews.ProtoSchema;
import org.microproxy.cache.HttpCache;
import org.microproxy.cache.MemoryCacheStore;
import org.microproxy.dns.DnssecHostResolver;
import org.microproxy.extras.ActivityLogger;
import org.microproxy.extras.ConcurrencyLimiter;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.HttpLogger;
import org.microproxy.extras.LogFormat;
import org.microproxy.extras.ResponseCompressor;
import org.microproxy.frames.FrameInterceptor;
import org.microproxy.quic.QuicFraming;
import org.microproxy.quic.QuicInterceptor;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tcp.TcpInterceptor;
import org.microproxy.udp.UdpInterceptor;

/** Default {@link HttpProxyServerBootstrap}. */
public final class DefaultHttpProxyServerBootstrap implements HttpProxyServerBootstrap {

    static final List<String> DEFAULT_TLS_PROTOCOLS = List.of("TLSv1.3", "TLSv1.2");

    String name = "MicroProxy";
    InetSocketAddress requestedAddress;
    int port = 8080;
    /** Whether the listener's port or address was given ({@link #withPort}, {@link #withAddress}), not defaulted. */
    boolean listenerGiven;
    boolean allowLocalOnly = true;
    /** Anyone who can connect may use the proxy, and that is meant; see {@link #refuseOpenProxy()}. */
    boolean allowOpenProxy;
    SslContextSource sslContextSource;
    boolean authenticateSslClients;
    ProxyAuthenticator proxyAuthenticator;
    ChainedProxyManager chainProxyManager;
    MitmManager mitmManager;
    HttpFiltersSource filtersSource = new HttpFiltersSourceAdapter();
    HttpCache httpCache;
    /** The request mirror, run after the filters sources and before the cache; null for none. */
    org.microproxy.extras.RequestMirror requestMirror;
    /** Where the proxy keeps its metrics; {@link StatsRegistry#NOOP} when they are off. */
    StatsRegistry stats = StatsRegistry.NOOP;
    /** Traces exchanges and flows; {@link FlowTracer#NOOP} when tracing is off. */
    FlowTracer tracer = FlowTracer.NOOP;
    FailureResponder failureResponder;
    boolean transparent;
    /** The port transparent TLS connections are routed to, on the host their SNI names. */
    int transparentTlsPort = 443;
    /** The UDP port of the transparent QUIC listener (0 for any); -1 for none. */
    int transparentQuicPort = -1;
    /** Host patterns whose TLS is tunnelled untouched / the only ones intercepted. */
    List<String> ignoreHosts = List.of();
    /** Hosts relayed as raw TCP even when they look like HTTP (mitmproxy's tcp_hosts). */
    List<String> tcpHosts = List.of();
    List<String> quicHosts = List.of();
    List<String> allowHosts = List.of();
    /** The fixed upstream in reverse proxy mode; null for a forward proxy. */
    ReverseProxyMode reverseProxy;
    org.microproxy.ReverseRoutes reverseRoutes;
    List<org.microproxy.JwtProvider> jwtProviders = List.of();
    boolean jwtBypassCorsPreflight;
    boolean keepHostHeader;
    /**
     * Path normalization: Envoy's normalize_path, merge_slashes and path_with_escaped_slashes_action;
     * null for the default, which depends on {@link #servesOwnOrigins()}.
     */
    Boolean normalizePath;
    Boolean mergeSlashes;
    PathWithEscapedSlashesAction pathWithEscapedSlashesAction;
    /** The listener serves SOCKS clients only ({@code socks5} mode) / besides HTTP ones. */
    boolean socksServer;
    boolean socksDetection;
    /** The reverse-tunnel relay's options; null when the proxy is no relay. */
    RelayOptions relay;
    /** The reverse-tunnel agent's options; null when the proxy is no agent. */
    AgentOptions agent;
    /**
     * Makes the server's {@link TunnelService} instead of the relay's or agent's own, for tests of
     * its lifecycle; null for the real one.
     */
    java.util.function.Function<DefaultHttpProxyServer, TunnelService> tunnelServiceForTests;
    /** Makes the sockets the TCP listeners accept on, by the listener's name, for tests; null for plain ones. */
    java.util.function.Function<String, java.net.ServerSocket> serverSocketsForTests;
    /** The idle timeout by default. */
    static final int IDLE_TIMEOUT_MILLIS = 70_000;
    Duration idleConnectionTimeout = Duration.ofMillis(IDLE_TIMEOUT_MILLIS);
    /** The connect timeout by default. */
    static final int CONNECT_TIMEOUT_MILLIS = 40_000;
    int connectTimeoutMs = CONNECT_TIMEOUT_MILLIS;
    boolean happyEyeballs = true;
    Duration happyEyeballsDelay = Duration.ofMillis(250);
    SocketBuffers socketBuffers = SocketBuffers.UNSET;
    Duration tlsHandshakeTimeout = Duration.ofSeconds(10);
    boolean littleProxyCompatibility;
    HostResolver serverResolver = new DefaultHostResolver();
    /**
     * How strict DNS clusters look their names up; null for the server resolver's way ({@link
     * ClusterDns#lookupOf}). For tests.
     */
    ClusterDns.Lookup clusterLookup;
    /** Which destinations may be connected to: internal ones are denied unless the operator allows them. */
    DestinationPolicy destinationPolicy = DestinationPolicy.denyInternal();
    final List<ActivityTracker> activityTrackers = new ArrayList<>();
    long readThrottleBytesPerSecond;
    long writeThrottleBytesPerSecond;
    InetSocketAddress localAddress;
    int maxInitialLineLength = 8192;
    int maxHeaderSize = 16384;
    /** {@link #withMaxHeaderSize} was called: {@code max_request_headers_kb} does not replace it. */
    boolean maxHeaderSizeSet;
    int maxChunkSize = 16384;
    boolean allowRequestToOriginServer;
    /** Fetch clients' own {@code https://} requests over TLS (forward proxy). */
    boolean tlsOrigination = true;
    String proxyAlias;
    /** Changes of the fields a Connection token cannot remove ({@link ProtectedHeaders#check}); lower-cased name to name as given. */
    final java.util.LinkedHashMap<String, String> protectedHeaders = new java.util.LinkedHashMap<>();
    boolean allowTrace;
    org.microproxy.RequestDecompression requestDecompression;
    ProxyProtocolMode proxyProtocolMode = ProxyProtocolMode.OFF;
    /** The peers whose PROXY headers are honored; the server does not start without any where it accepts them. */
    ProxyProtocol.TrustedSources proxyProtocolTrustedSources = ProxyProtocol.TrustedSources.NONE;
    /** The hops whose forwarding headers are believed; none by default. */
    ProxyProtocol.TrustedSources trustedProxies = ProxyProtocol.TrustedSources.NONE;
    /** The addresses that many clients share; none by default. */
    ProxyProtocol.TrustedSources sharedClientAddresses = ProxyProtocol.TrustedSources.NONE;
    ClientAddresses.Header trustedProxyHeader = ClientAddresses.Header.X_FORWARDED_FOR;
    org.microproxy.ForwardedHeadersAction forwardedHeaders = org.microproxy.ForwardedHeadersAction.SET;
    boolean forwardedHost;
    boolean sendProxyProtocol;
    /** Accept requests with both Transfer-Encoding and Content-Length (dropping the latter). */
    boolean allowChunkedLength;
    /** Keep the request of a client that ended its output. */
    boolean halfClosedClients;
    int maxWebSocketFrameBufferSize = 1 << 20;
    int maxWebSocketMessageSize = 16 << 20;
    boolean sharedServerConnectionPool;
    ServerConnectionPoolType serverConnectionPoolType = ServerConnectionPoolType.CONCURRENT_MAP;
    int maxConnectionsPerHost = 10;
    int maxConnections = 200;
    /** The most client connections at once, and from one client address; 0 for no limit. */
    /** -1 for a quarter of the heap, 0 for no limit. */
    long maxHeldBodyBytes = -1;
    /** -1 for what the proxy works out ({@link DownstreamConnectionLimits.Limits#of}), 0 for no limit. */
    int globalDownstreamMaxConnections = -1;
    boolean fitMemoryLimit;
    /** What the process is under; null to look. For tests. */
    SocketMemory socketMemoryForTests;
    /** Whether it is a clone's, and what the server it was made from works with for its memory limit; null for nothing. */
    boolean cloned;
    SocketMemory.Fit clonedFit;
    /** How many file descriptors the process may have; 0 to ask. For tests. */
    long descriptorsForTests;
    /** Likewise. */
    int maxConnectionsPerClient = -1;
    /**
     * The connection limits of the server this bootstrap was cloned from, which a server started
     * from it counts its connections against too; null for limits of its own. Setting either limit
     * clears it.
     */
    DownstreamConnectionLimits sharedDownstreamLimits;
    /** The limits on agents' connections, shared likewise. */
    DownstreamConnectionLimits sharedAgentLimits;
    /** Envoy's circuit breakers per upstream ({@link #withCircuitBreakers}); off unless set. */
    CircuitBreakers circuitBreakers = CircuitBreakers.unlimited();
    /** Whether somebody said so, rather than left them off. */
    boolean circuitBreakersGiven;
    /** Envoy's retry policy for requests to servers ({@link #withRetryPolicy}); null for none. */
    RetryPolicy retryPolicy;
    /** Envoy's outlier detection ({@link #withOutlierDetection}); null for none. */
    OutlierDetection outlierDetection;
    /** The active health check of chained proxies ({@link #withChainedProxyHealthCheck}); null for none. */
    org.microproxy.ChainedProxyHealthCheck chainedProxyHealthCheck;
    /** The proxies it checks besides those of an {@link UpstreamProxyManager}. */
    List<ChainedProxy> healthCheckedProxies = List.of();
    Duration poolIdleTimeout;
    /** Epic #93's upstream connection limits: requests per connection (0 = none), lifetime (zero = none), drain. */
    int upstreamMaxRequestsPerConnection;
    Duration upstreamMaxConnectionDuration = Duration.ZERO;
    Duration upstreamDrainTimeout = Duration.ofSeconds(5);
    boolean poolSharedMitmConnections;
    boolean poolPerRequestInMitm;
    /** Backoff between chained proxy attempts; {@link RetryBackoff#none()} when off. */
    RetryBackoff chainedProxyBackoff = RetryBackoff.none();
    /** TLS versions enabled on every TLS socket before configuration hooks; empty for the contexts' defaults. */
    List<String> tlsProtocols = DEFAULT_TLS_PROTOCOLS;
    /** Retry a server's TLS without SNI after its unrecognized_name alert; null for the default ({@link #retriesTlsWithoutSni()}). */
    /** The protocol policy layers ({@link #onAllProtocols}, {@link #onHttp1}, ...). */
    ProtocolPolicy.Builder allProtocolsPolicy = ProtocolPolicy.builder();
    Http1PolicyBuilder http1Policy = new Http1PolicyBuilder();
    ProtocolPolicy.Builder http2Policy = ProtocolPolicy.builder();
    ProtocolPolicy.Builder http3Policy = ProtocolPolicy.builder();
    /** Headers removed from requests sent upstream, in the order given, without duplicates. */
    final java.util.LinkedHashMap<String, String> strippedRequestHeaders = new java.util.LinkedHashMap<>();
    /** Whether to remove HTTP/3 alternatives from Alt-Svc; null for the default (see {@link #stripsAltSvcH3()}). */
    Boolean altSvcH3Stripping;
    /**
     * Whether intercepted TLS and the TLS listener offer HTTP/2; null for the default (on when the
     * http2-codec module is present, see {@link DefaultHttpProxyServer}).
     */
    Boolean http2;
    /** Whether TLS connections to servers offer HTTP/2; null for the default, as for {@link #http2}. */
    Boolean http2Upstream;
    /** Whether the plain listener serves HTTP/2 with prior knowledge. */
    boolean http2Cleartext;
    /** Whether the plain listener serves nothing else (h2c whatever {@link #http2Cleartext} says). */
    boolean http2CleartextOnly;
    Http2Options http2Options = Http2Options.DEFAULT;
    /** Whether a reverse proxy serves HTTP/3 on UDP. */
    boolean http3;
    /** Whether servers known to speak HTTP/3 are reached over it. */
    boolean http3Upstream;
    /** Servers reached over HTTP/3 without an Alt-Svc advertisement. */
    List<String> http3UpstreamHosts = List.of();
    Http3Options http3Options = Http3Options.DEFAULT;
    /** Whether a forward proxy serves CONNECT-UDP on its TCP listener without HTTP/3 too. */
    boolean connectUdp;
    /** Sees every HTTP/2 and HTTP/3 frame; null for none. */
    FrameInterceptor frameInterceptor;
    boolean hookFailureModeAllow;
    ScriptCallObserver scriptCallObserver;
    /** Sees the bytes of raw TCP tunnels; null for none. */
    TcpInterceptor tcpInterceptor;
    UdpInterceptor udpInterceptor;
    QuicInterceptor quicInterceptor;
    QuicFraming quicFraming = QuicFraming.defaults();
    /** How long stopping lets exchanges finish, and how long a drain lasts. */
    Duration drainTime = Duration.ofSeconds(10);
    int reloadMaxLoginChecks = 64;
    Duration reloadLoginTimeout = Duration.ofSeconds(10);
    DrainStrategy drainStrategy = DrainStrategy.GRADUAL;
    /** The path the proxy answers health checks on; null for none. */
    String healthCheckPath;
    boolean healthCheckPassThrough;
    /** Where the admin listener listens; null for none. */
    InetSocketAddress adminAddress;
    /** What admin requests must present; null for nothing. */
    String adminToken;
    /** Whether a non-loopback admin listener may run without a token. */
    boolean adminInsecure;
    /** Where the read-only stats listener listens; null for none. */
    InetSocketAddress statsAddress;
    /** The stats listener's extra paths, each to the path it answers as. */
    Map<String, String> statsPaths = Map.of();
    /** What {@code /ready} also needs; null for nothing. */
    java.util.function.BooleanSupplier readinessCheck;
    /** The overload manager; null for none. */
    org.microproxy.OverloadManager overloadManager;
    /** The command line, for the admin's {@code /server_info}. */
    List<String> commandLineOptions = List.of();
    /** Whether the loggers the command line and the properties file ask for show the values in URLs' queries. */
    boolean logQueryValues;
    org.microproxy.Groups groups;
    org.microproxy.GroupDirection groupDirection;
    /** Whether it was made from properties that have no groups: nobody has judged their keys ({@link GroupRules#KEYS}). */
    boolean fileWithoutGroups;
    /** The {@link SecurityWarnings} the servers this one is a clone of have logged. */
    // (Alone of all here it changes while the settings are in use: a reload adds to it as a clone takes a copy.)
    final java.util.Set<String> securityWarningsTold = java.util.concurrent.ConcurrentHashMap.newKeySet();

    DefaultHttpProxyServerBootstrap() {}

    /**
     * Whether the TLS listener requires client certificates: as {@link #withAuthenticateSslClients}
     * says, or as the CA for them in its files does.
     */
    boolean requiresClientCertificates() {
        return sslContextSource != null && (authenticateSslClients
                || sslContextSource instanceof org.microproxy.tls.CertificateFiles files && files.requiresClientCertificate());
    }

    DefaultHttpProxyServerBootstrap copy() {
        DefaultHttpProxyServerBootstrap c = new DefaultHttpProxyServerBootstrap();
        c.name = name;
        c.requestedAddress = requestedAddress;
        c.port = port;
        c.listenerGiven = listenerGiven;
        c.allowLocalOnly = allowLocalOnly;
        c.allowOpenProxy = allowOpenProxy;
        c.sslContextSource = sslContextSource;
        c.authenticateSslClients = authenticateSslClients;
        c.proxyAuthenticator = proxyAuthenticator;
        c.chainProxyManager = chainProxyManager;
        c.mitmManager = mitmManager;
        c.filtersSource = filtersSource;
        c.httpCache = httpCache;
        c.requestMirror = requestMirror;
        c.stats = stats;
        c.tracer = tracer;
        c.failureResponder = failureResponder;
        c.transparent = transparent;
        c.transparentTlsPort = transparentTlsPort;
        c.transparentQuicPort = transparentQuicPort;
        c.ignoreHosts = ignoreHosts;
        c.tcpHosts = tcpHosts;
        c.quicHosts = quicHosts;
        c.allowHosts = allowHosts;
        c.reverseProxy = reverseProxy;
        c.reverseRoutes = reverseRoutes;
        c.jwtProviders = jwtProviders;
        c.jwtBypassCorsPreflight = jwtBypassCorsPreflight;
        c.keepHostHeader = keepHostHeader;
        c.normalizePath = normalizePath;
        c.mergeSlashes = mergeSlashes;
        c.pathWithEscapedSlashesAction = pathWithEscapedSlashesAction;
        c.socksServer = socksServer;
        c.socksDetection = socksDetection;
        c.relay = relay;
        c.agent = agent;
        c.tunnelServiceForTests = tunnelServiceForTests;
        c.serverSocketsForTests = serverSocketsForTests;
        c.idleConnectionTimeout = idleConnectionTimeout;
        c.connectTimeoutMs = connectTimeoutMs;
        c.happyEyeballs = happyEyeballs;
        c.happyEyeballsDelay = happyEyeballsDelay;
        c.socketBuffers = socketBuffers;
        c.tlsHandshakeTimeout = tlsHandshakeTimeout;
        c.littleProxyCompatibility = littleProxyCompatibility;
        c.serverResolver = serverResolver;
        c.clusterLookup = clusterLookup;
        c.destinationPolicy = destinationPolicy;
        c.activityTrackers.addAll(activityTrackers);
        c.readThrottleBytesPerSecond = readThrottleBytesPerSecond;
        c.writeThrottleBytesPerSecond = writeThrottleBytesPerSecond;
        c.localAddress = localAddress;
        c.maxInitialLineLength = maxInitialLineLength;
        c.maxHeaderSize = maxHeaderSize;
        c.maxHeaderSizeSet = maxHeaderSizeSet;
        c.maxChunkSize = maxChunkSize;
        c.allowRequestToOriginServer = allowRequestToOriginServer;
        c.tlsOrigination = tlsOrigination;
        c.proxyAlias = proxyAlias;
        c.protectedHeaders.putAll(protectedHeaders);
        c.allowTrace = allowTrace;
        c.requestDecompression = requestDecompression;
        c.proxyProtocolMode = proxyProtocolMode;
        c.proxyProtocolTrustedSources = proxyProtocolTrustedSources;
        c.trustedProxies = trustedProxies;
        c.sharedClientAddresses = sharedClientAddresses;
        c.trustedProxyHeader = trustedProxyHeader;
        c.forwardedHeaders = forwardedHeaders;
        c.forwardedHost = forwardedHost;
        c.sendProxyProtocol = sendProxyProtocol;
        c.allowChunkedLength = allowChunkedLength;
        c.halfClosedClients = halfClosedClients;
        c.maxWebSocketFrameBufferSize = maxWebSocketFrameBufferSize;
        c.maxWebSocketMessageSize = maxWebSocketMessageSize;
        c.sharedServerConnectionPool = sharedServerConnectionPool;
        c.serverConnectionPoolType = serverConnectionPoolType;
        c.maxConnectionsPerHost = maxConnectionsPerHost;
        c.maxConnections = maxConnections;
        c.maxHeldBodyBytes = maxHeldBodyBytes;
        c.globalDownstreamMaxConnections = globalDownstreamMaxConnections;
        c.fitMemoryLimit = fitMemoryLimit;
        c.socketMemoryForTests = socketMemoryForTests;
        c.descriptorsForTests = descriptorsForTests;
        c.cloned = cloned;
        c.clonedFit = clonedFit;
        c.maxConnectionsPerClient = maxConnectionsPerClient;
        c.sharedDownstreamLimits = sharedDownstreamLimits;
        c.sharedAgentLimits = sharedAgentLimits;
        c.circuitBreakers = circuitBreakers;
        c.circuitBreakersGiven = circuitBreakersGiven;
        c.retryPolicy = retryPolicy;
        c.outlierDetection = outlierDetection;
        c.chainedProxyHealthCheck = chainedProxyHealthCheck;
        c.healthCheckedProxies = healthCheckedProxies;
        c.poolIdleTimeout = poolIdleTimeout;
        c.upstreamMaxRequestsPerConnection = upstreamMaxRequestsPerConnection;
        c.upstreamMaxConnectionDuration = upstreamMaxConnectionDuration;
        c.upstreamDrainTimeout = upstreamDrainTimeout;
        c.poolSharedMitmConnections = poolSharedMitmConnections;
        c.poolPerRequestInMitm = poolPerRequestInMitm;
        c.chainedProxyBackoff = chainedProxyBackoff;
        c.strippedRequestHeaders.putAll(strippedRequestHeaders);
        c.tlsProtocols = tlsProtocols;
        c.allProtocolsPolicy = ProtocolPolicy.builder().preset(allProtocolsPolicy.build());
        c.http1Policy = new Http1PolicyBuilder().preset(http1Policy.build());
        c.http2Policy = ProtocolPolicy.builder().preset(http2Policy.build());
        c.http3Policy = ProtocolPolicy.builder().preset(http3Policy.build());
        c.altSvcH3Stripping = altSvcH3Stripping;
        c.http2 = http2;
        c.http2Upstream = http2Upstream;
        c.http2Cleartext = http2Cleartext;
        c.http2CleartextOnly = http2CleartextOnly;
        c.http2Options = http2Options;
        c.http3 = http3;
        c.http3Upstream = http3Upstream;
        c.http3UpstreamHosts = http3UpstreamHosts;
        c.http3Options = http3Options;
        c.connectUdp = connectUdp;
        c.frameInterceptor = frameInterceptor;
        c.hookFailureModeAllow = hookFailureModeAllow;
        c.scriptCallObserver = scriptCallObserver;
        c.tcpInterceptor = tcpInterceptor;
        c.udpInterceptor = udpInterceptor;
        c.quicInterceptor = quicInterceptor;
        c.quicFraming = quicFraming;
        c.drainTime = drainTime;
        c.reloadMaxLoginChecks = reloadMaxLoginChecks;
        c.reloadLoginTimeout = reloadLoginTimeout;
        c.drainStrategy = drainStrategy;
        c.healthCheckPath = healthCheckPath;
        c.healthCheckPassThrough = healthCheckPassThrough;
        c.adminAddress = adminAddress;
        c.adminToken = adminToken;
        c.adminInsecure = adminInsecure;
        c.statsAddress = statsAddress;
        c.statsPaths = statsPaths;
        c.readinessCheck = readinessCheck;
        c.overloadManager = overloadManager;
        c.commandLineOptions = commandLineOptions;
        c.logQueryValues = logQueryValues;
        c.groups = groups;
        c.groupDirection = groupDirection;
        c.fileWithoutGroups = fileWithoutGroups;
        c.securityWarningsTold.addAll(securityWarningsTold);
        return c;
    }

    /** Reads the keys documented in docs/reference/properties.md from a properties file. */
    static DefaultHttpProxyServerBootstrap fromProperties(Path path) throws IOException {
        return fromProperties(path, null, null, false);
    }

    /**
     * Reads a properties file, handing its tunnel mode and {@code tunnel_*} settings, if it has any,
     * to {@code tunnel} instead of applying them when {@code tunnel} is not null: the launcher
     * applies them together with its flags (see {@link TunnelSettings.Sources}). Its clusters and
     * routes go to {@code routes} in the same way. {@code logQueryValues} is {@code log_query_values}
     * whatever the file says.
     */
    static DefaultHttpProxyServerBootstrap fromProperties(Path path, BiConsumer<String, Map<String, String>> tunnel,
            RouteSettings routes, boolean logQueryValues) throws IOException {
        Properties props = GroupRules.read(path, RouteSettings.FileProperties::new, new java.util.HashMap<>());
        return fromProperties(props, tunnel, routes, logQueryValues);
    }

    static DefaultHttpProxyServerBootstrap fromProperties(Properties props, BiConsumer<String, Map<String, String>> tunnel,
            RouteSettings routes, boolean logQueryValues) {
        DefaultHttpProxyServerBootstrap b = new DefaultHttpProxyServerBootstrap();
        // (Before the file's loggers are made: the flag holds for them too.)
        b.logQueryValues = logQueryValues;
        b.applyProperties(props, tunnel, routes);
        return b;
    }

    /** The settings as they are now, which later changes of this bootstrap do not reach. */
    public DefaultHttpProxyServerBootstrap snapshot() {
        return copy();
    }

    static DefaultHttpProxyServerBootstrap fromProperties(Properties props) {
        DefaultHttpProxyServerBootstrap b = new DefaultHttpProxyServerBootstrap();
        b.applyProperties(props);
        return b;
    }

    /** {@return whether loggers made from flags and properties show the values in URLs' queries ({@code log_query_values})} */
    public boolean logsQueryValues() {
        return logQueryValues;
    }

    /**
     * Has loggers that flags and properties ask for from now on show the values in URLs' queries.
     *
     * @param show whether to show them
     */
    public void logQueryValues(boolean show) {
        this.logQueryValues = show;
    }

    void applyProperties(Properties p) {
        applyProperties(p, null, null);
    }

    private void applyProperties(Properties p, BiConsumer<String, Map<String, String>> deferredTunnel,
            RouteSettings deferredRoutes) {
        // (First: with groups, nothing is made of a setting that is not for them.)
        fileWithoutGroups = !GroupRules.apply(this, p);
        if (bool(p, "log_query_values")) logQueryValues = true;
        if (p.containsKey("name")) withName(p.getProperty("name"));
        if (p.containsKey("port")) withPort(Integer.parseInt(p.getProperty("port").strip()));
        if (p.containsKey("address")) withAddress(parseAddress(p.getProperty("address")));
        if (p.containsKey("allow_local_only")) withAllowLocalOnly(bool(p, "allow_local_only"));
        if (p.containsKey("allow_open_proxy")) allowOpenProxy(bool(p, "allow_open_proxy"));
        if (p.containsKey("transparent")) withTransparent(bool(p, "transparent"));
        if (p.containsKey("transparent_tls_port")) {
            withTransparentTlsPort(Integer.parseInt(p.getProperty("transparent_tls_port").strip()));
        }
        if (p.containsKey("transparent_quic_port")) {
            withTransparentQuicPort(Integer.parseInt(p.getProperty("transparent_quic_port").strip()));
        }
        if (p.containsKey("ignore_hosts")) {
            withIgnoreHosts(HostRules.split(p.getProperty("ignore_hosts")).toArray(String[]::new));
        }
        if (p.containsKey("allow_hosts")) {
            withAllowHosts(HostRules.split(p.getProperty("allow_hosts")).toArray(String[]::new));
        }
        if (p.containsKey("tcp_hosts")) {
            withTcpHosts(HostRules.split(p.getProperty("tcp_hosts")).toArray(String[]::new));
        }
        if (p.containsKey("quic_hosts")) {
            withQuicHosts(HostRules.split(p.getProperty("quic_hosts")).toArray(String[]::new));
        }
        if (p.containsKey("quic_framing")) withQuicFraming(quicFraming.withRules(p.getProperty("quic_framing")));
        if (p.containsKey("quic_max_message_size")) {
            withQuicFraming(quicFraming.withMaxMessageSize(Integer.parseInt(p.getProperty("quic_max_message_size").strip())));
        }
        if (p.containsKey("quic_message_error_code")) {
            withQuicFraming(quicFraming.withErrorCode(Long.decode(p.getProperty("quic_message_error_code").strip())));
        }
        String tunnelMode = null;
        if (p.containsKey("mode") && TunnelSettings.isTunnelMode(p.getProperty("mode"))) {
            // relay or agent:<uri>[,<uri>...], which have no reverse proxy upstream and serve no SOCKS.
            tunnelMode = p.getProperty("mode").strip();
            withReverseProxy((ReverseProxyMode) null);
            withSocksServer(false);
        } else if (p.containsKey("mode")) {
            String mode = p.getProperty("mode").strip();
            withReverseProxy(ReverseProxyMode.parseMode(mode));
            if (mode.equals("transparent")) withTransparent(true);
            withSocksServer(mode.equals("socks5"));
        }
        Map<String, String> tunnel = TunnelSettings.read(p);
        if (tunnelMode != null || !tunnel.isEmpty()) {
            if (deferredTunnel != null) {
                deferredTunnel.accept(tunnelMode, tunnel);
            } else {
                TunnelSettings.apply(this, tunnelMode, tunnel, false, null);
            }
        }
        if (deferredRoutes != null) {
            deferredRoutes.read(p);
        } else {
            new RouteSettings().read(p).apply(this, warning -> System.getLogger(RouteSettings.class.getName())
                    .log(System.Logger.Level.WARNING, warning));
        }
        if (p.containsKey("socks")) withSocksDetection(bool(p, "socks"));
        if (p.containsKey("jwt_bypass_cors_preflight")) withJwtBypassCorsPreflight(bool(p, "jwt_bypass_cors_preflight"));
        if (p.containsKey("keep_host_header")) withKeepHostHeader(bool(p, "keep_host_header"));
        if (p.containsKey("normalize_path")) withNormalizePath(bool(p, "normalize_path"));
        if (p.containsKey("merge_slashes")) withMergeSlashes(bool(p, "merge_slashes"));
        if (p.containsKey("hook_failure_mode_allow")) withHookFailureModeAllow(bool(p, "hook_failure_mode_allow"));
        if (p.containsKey("path_with_escaped_slashes_action")) {
            withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.parse(p.getProperty("path_with_escaped_slashes_action")));
        }
        if (p.containsKey("idle_connection_timeout")) {
            withIdleConnectionTimeout(Integer.parseInt(p.getProperty("idle_connection_timeout").strip()));
        }
        if (p.containsKey("connect_timeout")) {
            withConnectTimeout(Integer.parseInt(p.getProperty("connect_timeout").strip()));
        }
        if (p.containsKey("happy_eyeballs")) withHappyEyeballs(bool(p, "happy_eyeballs"));
        if (p.containsKey("happy_eyeballs_delay")) {
            withHappyEyeballsDelay(Duration.ofMillis(Long.parseLong(p.getProperty("happy_eyeballs_delay").strip())));
        }
        if (p.containsKey("socket_upstream_receive_buffer")) {
            withUpstreamReceiveBufferSize(Integer.parseInt(p.getProperty("socket_upstream_receive_buffer").strip()));
        }
        if (p.containsKey("socket_upstream_send_buffer")) {
            withUpstreamSendBufferSize(Integer.parseInt(p.getProperty("socket_upstream_send_buffer").strip()));
        }
        if (p.containsKey("socket_client_send_buffer")) {
            withClientSendBufferSize(Integer.parseInt(p.getProperty("socket_client_send_buffer").strip()));
        }
        if (p.containsKey("socket_client_receive_buffer")) {
            withClientReceiveBufferSize(Integer.parseInt(p.getProperty("socket_client_receive_buffer").strip()));
        }
        if (p.containsKey("request_head_timeout")) {
            withRequestHeadTimeout(Duration.ofMillis(Long.parseLong(p.getProperty("request_head_timeout").strip())));
        }
        // Epic #93's connection, stream and header limits, for every client protocol: the same
        // names and values as their policy.<name> keys.
        for (String name : List.of("max_requests_per_connection", "max_connection_duration", "drain_timeout",
                "request_timeout", "stream_idle_timeout", "max_stream_duration", "max_headers_count",
                "max_request_headers_kb", "headers_with_underscores_action")) {
            if (p.containsKey(name)) allProtocolsPolicy.set(name, p.getProperty(name));
        }
        if (p.containsKey("littleproxy_compatibility")) {
            withLittleProxyCompatibility(bool(p, "littleproxy_compatibility"));
        }
        if (p.containsKey("tls_protocols")) {
            withTlsProtocols(p.getProperty("tls_protocols").split(","));
        }
        if (p.containsKey("tls_retry_without_sni")) withTlsRetryWithoutSni(bool(p, "tls_retry_without_sni"));
        // Protocol policies: policy.<field> for every protocol, policy.http1.<field> and so on;
        // preset first, so that the other fields of the same layer win over it.
        java.util.Set<String> policyKeys = new java.util.HashSet<>();
        for (String scope : List.of("", "http1.", "http2.", "http3.")) {
            ProtocolPolicy.Builder layer = policyLayer(scope);
            List<String> names = new ArrayList<>(ProtocolPolicy.configurationNames());
            if (scope.equals("http1.")) names.add("allow_chunked_length");
            for (String name : names) {
                String key = "policy." + scope + name;
                policyKeys.add(key);
                if (p.containsKey(key)) layer.set(name, p.getProperty(key));
            }
        }
        for (String key : p.stringPropertyNames()) {
            if (key.startsWith("policy.") && !policyKeys.contains(key)) {
                throw new IllegalArgumentException("unknown protocol policy key: " + key
                        + (key.endsWith(".allow_chunked_length") ? " (HTTP/1 only: policy.http1.allow_chunked_length)" : ""));
            }
        }
        if (p.containsKey("tls_handshake_timeout")) {
            withTlsHandshakeTimeout(Duration.ofMillis(Long.parseLong(p.getProperty("tls_handshake_timeout").strip())));
        }
        if (p.containsKey("max_initial_line_length")) {
            withMaxInitialLineLength(Integer.parseInt(p.getProperty("max_initial_line_length").strip()));
        }
        if (p.containsKey("max_header_size")) {
            withMaxHeaderSize(Integer.parseInt(p.getProperty("max_header_size").strip()));
        }
        if (p.containsKey("max_chunk_size")) {
            withMaxChunkSize(Integer.parseInt(p.getProperty("max_chunk_size").strip()));
        }
        if (p.containsKey("nic")) withNetworkInterface(new InetSocketAddress(p.getProperty("nic").strip(), 0));
        if (p.containsKey("proxy_alias")) withProxyAlias(p.getProperty("proxy_alias").strip());
        if (p.containsKey("protected_headers")) plusProtectedHeaders(p.getProperty("protected_headers").split(","));
        if (p.containsKey("allow_trace")) withAllowTrace(bool(p, "allow_trace"));
        decompressRequests(p);
        if (p.containsKey("allow_requests_to_origin_server")) {
            withAllowRequestToOriginServer(bool(p, "allow_requests_to_origin_server"));
        }
        if (p.containsKey("originate_tls")) withTlsOrigination(bool(p, "originate_tls"));
        if (p.containsKey("allow_proxy_protocol")) {
            withAcceptProxyProtocol(ProxyProtocolMode.parse(p.getProperty("allow_proxy_protocol")));
        }
        if (p.containsKey("proxy_protocol_trusted_sources")) {
            withProxyProtocolTrustedSources(p.getProperty("proxy_protocol_trusted_sources").split(","));
        }
        if (p.containsKey("send_proxy_protocol")) withSendProxyProtocol(bool(p, "send_proxy_protocol"));
        if (p.containsKey("shared_client_addresses")) {
            withSharedClientAddresses(p.getProperty("shared_client_addresses").split(","));
        }
        if (p.containsKey("trusted_proxies")) {
            withTrustedProxies(p.getProperty("trusted_proxies").split(","));
        }
        if (p.containsKey("forwarded_headers")) {
            withForwardedHeaders(org.microproxy.ForwardedHeadersAction.parse(p.getProperty("forwarded_headers")));
        }
        if (p.containsKey("forwarded_host")) withForwardedHost(bool(p, "forwarded_host"));
        if (p.containsKey("trusted_proxy_header")) withTrustedProxyHeader(p.getProperty("trusted_proxy_header"));
        if (p.containsKey("proxy_auth_file")) {
            withProxyAuthenticator(ConfigReloader.logins(p, java.nio.file.Path.of(p.getProperty("proxy_auth_file").strip())));
        }
        if (p.containsKey("reload_max_login_checks")) {
            withReloadMaxLoginChecks(Integer.parseInt(p.getProperty("reload_max_login_checks").strip()));
        }
        if (p.containsKey("reload_login_timeout")) {
            withReloadLoginTimeout(Duration.ofMillis(Long.parseLong(p.getProperty("reload_login_timeout").strip())));
        }
        if (p.containsKey("allow_chunked_length")) withAllowChunkedLength(bool(p, "allow_chunked_length"));
        if (p.containsKey("half_closed_clients")) withHalfClosedClients(bool(p, "half_closed_clients"));
        if (p.containsKey("use_shared_server_connection_pool")) {
            withSharedServerConnectionPool(bool(p, "use_shared_server_connection_pool"));
        }
        if (p.containsKey("server_connection_pool_type")) {
            withServerConnectionPoolType(ServerConnectionPoolType.valueOf(
                    p.getProperty("server_connection_pool_type").strip().toUpperCase(Locale.ROOT)));
        }
        if (p.containsKey("max_connections_per_host")) {
            withMaxConnectionsPerHost(Integer.parseInt(p.getProperty("max_connections_per_host").strip()));
        }
        if (p.containsKey("max_total_connections")) {
            withMaxConnections(Integer.parseInt(p.getProperty("max_total_connections").strip()));
        }
        if (p.containsKey("fit_memory_limit")) {
            withFitMemoryLimit(Boolean.parseBoolean(p.getProperty("fit_memory_limit").strip()));
        }
        if (p.containsKey("global_downstream_max_connections")) {
            withGlobalDownstreamMaxConnections(
                    Integer.parseInt(p.getProperty("global_downstream_max_connections").strip()));
        }
        if (p.containsKey("max_held_body_bytes")) {
            withMaxHeldBodyBytes(Long.parseLong(p.getProperty("max_held_body_bytes").strip()));
        }
        if (p.containsKey("max_connections_per_client")) {
            withMaxConnectionsPerClient(Integer.parseInt(p.getProperty("max_connections_per_client").strip()));
        }
        applyCircuitBreakerProperties(p, deferredRoutes);
        applyRetryPolicyProperties(p);
        if (p.containsKey("outlier_detection")) {
            withOutlierDetection(parseOutlierDetection(p.getProperty("outlier_detection")));
        }
        if (p.containsKey("pool_idle_timeout")) {
            withPoolIdleTimeout(Duration.ofSeconds(Long.parseLong(p.getProperty("pool_idle_timeout").strip())));
        }
        if (p.containsKey("upstream_max_requests_per_connection")) {
            withUpstreamMaxRequestsPerConnection(
                    Integer.parseInt(p.getProperty("upstream_max_requests_per_connection").strip()));
        }
        if (p.containsKey("upstream_max_connection_duration")) {
            withUpstreamMaxConnectionDuration(
                    Duration.ofMillis(Long.parseLong(p.getProperty("upstream_max_connection_duration").strip())));
        }
        if (p.containsKey("upstream_drain_timeout")) {
            withUpstreamDrainTimeout(Duration.ofMillis(Long.parseLong(p.getProperty("upstream_drain_timeout").strip())));
        }
        if (p.containsKey("pool_shared_mitm_connections")) {
            withPoolSharedMitmConnections(bool(p, "pool_shared_mitm_connections"));
        }
        if (p.containsKey("pool_per_request_in_mitm")) {
            withPoolPerRequestInMitm(bool(p, "pool_per_request_in_mitm"));
        }
        if (p.containsKey("upstream_proxy") || p.containsKey("upstream_https_proxy")) {
            withChainProxyManager(UpstreamProxyManager.of(
                    ProxyUtils.chainedProxyUrls("upstream_proxy", p.getProperty("upstream_proxy")),
                    ProxyUtils.chainedProxyUrls("upstream_https_proxy", p.getProperty("upstream_https_proxy")), NoProxyRules.parse(p.getProperty("no_proxy")))
                    .withFallbackToDirect(bool(p, "upstream_fallback_to_direct")));
        } else if (bool(p, "use_env_proxy")) {
            UpstreamProxyManager fromEnv = UpstreamProxyManager.fromEnvironment(System.getenv());
            if (fromEnv != null) withChainProxyManager(fromEnv);
        }
        if (p.containsKey("chained_proxy_health_check")) {
            withChainedProxyHealthCheck(org.microproxy.ChainedProxyHealthCheck.parse(p.getProperty("chained_proxy_health_check")),
                    healthChecked("chained_proxy_health_check_for", p.getProperty("chained_proxy_health_check_for")));
        } else if (p.containsKey("chained_proxy_health_check_for")) {
            throw new IllegalArgumentException("chained_proxy_health_check_for needs chained_proxy_health_check");
        }
        if (p.containsKey("chained_proxy_backoff_initial_ms")) {
            Duration initial = Duration.ofMillis(Long.parseLong(p.getProperty("chained_proxy_backoff_initial_ms").strip()));
            Duration max = p.containsKey("chained_proxy_backoff_max_ms")
                    ? Duration.ofMillis(Long.parseLong(p.getProperty("chained_proxy_backoff_max_ms").strip()))
                    : initial.multipliedBy(8);
            RetryBackoff backoff = !p.containsKey("chained_proxy_backoff_jitter") || bool(p, "chained_proxy_backoff_jitter")
                    ? RetryBackoff.exponentialWithJitter(initial, max) : RetryBackoff.exponential(initial, max);
            if (p.containsKey("chained_proxy_backoff_budget_ms")) {
                backoff = backoffBudget(backoff, p.getProperty("chained_proxy_backoff_budget_ms"));
            }
            withChainedProxyRetryBackoff(backoff);
        } else {
            for (String key : List.of("chained_proxy_backoff_max_ms", "chained_proxy_backoff_jitter",
                    "chained_proxy_backoff_budget_ms")) {
                if (p.containsKey(key)) throw new IllegalArgumentException(key + " needs chained_proxy_backoff_initial_ms");
            }
        }
        if (bool(p, "strip_tracing_headers")) withoutTracingHeadersUpstream();
        if (p.containsKey("strip_request_headers")) {
            plusStrippedRequestHeaders(p.getProperty("strip_request_headers").split(","));
        }
        if (p.containsKey("strip_alt_svc_h3")) withAltSvcH3Stripping(bool(p, "strip_alt_svc_h3"));
        if (p.containsKey("http2")) withHttp2(bool(p, "http2"));
        if (p.containsKey("http2_upstream")) withHttp2Upstream(bool(p, "http2_upstream"));
        if (p.containsKey("http2_cleartext")) withHttp2Cleartext(bool(p, "http2_cleartext"));
        if (p.containsKey("http2_cleartext_only")) withHttp2CleartextOnly(bool(p, "http2_cleartext_only"));
        if (p.containsKey("http2_max_concurrent_streams") || p.containsKey("http2_initial_window_size")
                || p.containsKey("http2_connection_window_size") || p.containsKey("http2_coalesce")) {
            Http2Options.Builder h2 = http2Options.toBuilder();
            if (p.containsKey("http2_max_concurrent_streams")) {
                h2.maxConcurrentStreams(Integer.parseInt(p.getProperty("http2_max_concurrent_streams").strip()));
            }
            if (p.containsKey("http2_initial_window_size")) {
                h2.initialWindowSize(Integer.parseInt(p.getProperty("http2_initial_window_size").strip()));
            }
            if (p.containsKey("http2_connection_window_size")) {
                h2.connectionWindowSize(Integer.parseInt(p.getProperty("http2_connection_window_size").strip()));
            }
            if (p.containsKey("http2_coalesce")) h2.coalesceConnections(bool(p, "http2_coalesce"));
            withHttp2Options(h2.build());
        }
        if (p.containsKey("http3")) withHttp3(bool(p, "http3"));
        if (p.containsKey("masque")) withConnectUdp(bool(p, "masque"));
        if (p.containsKey("http3_upstream")) withHttp3Upstream(bool(p, "http3_upstream"));
        if (p.containsKey("http3_upstream_hosts")) {
            withHttp3UpstreamHosts(HostRules.split(p.getProperty("http3_upstream_hosts")).toArray(String[]::new));
        }
        if (p.containsKey("http3_max_concurrent_streams") || p.containsKey("http3_alt_svc") || p.containsKey("http3_retry")
                || p.containsKey("http3_0rtt") || p.containsKey("quic_without_proxy_protocol") || p.containsKey("http3_upstream_0rtt")
                || p.containsKey("transparent_quic_relay_idle_timeout") || p.containsKey("quic_congestion")
                || p.containsKey("masque_udp_template") || p.containsKey("masque_udp_idle_timeout")
                || p.containsKey("masque_max_udp_flows") || p.containsKey("masque_max_udp_flows_per_connection") || p.containsKey("masque_intercept_quic")
                || p.containsKey("masque_release_wait")
                || p.containsKey("masque_quic_ports") || p.containsKey("qlog_dir") || p.containsKey("qlog_max_files")) {
            Http3Options.Builder h3 = http3Options.toBuilder();
            if (p.containsKey("qlog_dir")) h3.qlogDirectory(Path.of(p.getProperty("qlog_dir").strip()));
            if (p.containsKey("qlog_max_files")) h3.qlogMaxFiles(Integer.parseInt(p.getProperty("qlog_max_files").strip()));
            if (p.containsKey("masque_intercept_quic")) h3.connectUdpInterceptQuic(bool(p, "masque_intercept_quic"));
            if (p.containsKey("masque_quic_ports")) h3.connectUdpQuicPorts(parsePorts(p.getProperty("masque_quic_ports")));
            if (p.containsKey("masque_udp_template")) h3.connectUdpTemplate(p.getProperty("masque_udp_template").strip());
            if (p.containsKey("masque_udp_idle_timeout")) {
                h3.connectUdpIdleTimeout(Duration.ofSeconds(Long.parseLong(p.getProperty("masque_udp_idle_timeout").strip())));
            }
            if (p.containsKey("masque_max_udp_flows") || p.containsKey("masque_max_udp_flows_per_connection")) {
                h3.connectUdpMaxFlows(
                        Integer.parseInt(p.getProperty("masque_max_udp_flows", Integer.toString(http3Options.connectUdpMaxFlows())).strip()),
                        Integer.parseInt(p.getProperty("masque_max_udp_flows_per_connection",
                                Integer.toString(http3Options.connectUdpMaxFlowsPerConnection())).strip()));
            }
            if (p.containsKey("masque_release_wait")) {
                h3.connectUdpReleaseWait(Duration.ofMillis(Long.parseLong(p.getProperty("masque_release_wait").strip())));
            }
            if (p.containsKey("http3_max_concurrent_streams")) {
                h3.maxConcurrentStreams(Integer.parseInt(p.getProperty("http3_max_concurrent_streams").strip()));
            }
            if (p.containsKey("http3_alt_svc")) h3.altSvc(bool(p, "http3_alt_svc"));
            if (p.containsKey("http3_retry")) h3.retry(bool(p, "http3_retry"));
            if (p.containsKey("http3_0rtt")) h3.zeroRtt(bool(p, "http3_0rtt"));
            if (p.containsKey("quic_without_proxy_protocol")) {
                h3.quicWithoutProxyProtocol(bool(p, "quic_without_proxy_protocol"));
            }
            if (p.containsKey("http3_upstream_0rtt")) h3.upstreamZeroRtt(bool(p, "http3_upstream_0rtt"));
            if (p.containsKey("transparent_quic_relay_idle_timeout")) {
                h3.transparentRelayIdleTimeout(Duration.ofSeconds(
                        Long.parseLong(p.getProperty("transparent_quic_relay_idle_timeout").strip())));
            }
            if (p.containsKey("quic_congestion")) {
                h3.quicCongestionControl(Http3Options.QuicCongestionControl.parse(p.getProperty("quic_congestion")));
            }
            withHttp3Options(h3.build());
        }
        ListenerCertificates listener = new ListenerCertificates(false);
        if (p.containsKey("listener_keystore")) listener.keyStore = Path.of(p.getProperty("listener_keystore").strip());
        listener.keyStorePassword = p.getProperty("listener_keystore_password", "");
        paths(p, "listener_cert", listener.certificates);
        paths(p, "listener_key", listener.keys);
        if (p.containsKey("listener_client_ca")) listener.clientCa = Path.of(p.getProperty("listener_client_ca").strip());
        listener.requireSniMatch = bool(p, "listener_require_sni_match");
        try {
            listener.apply(this);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
        if (p.containsKey("dnssec")) withUseDnsSec(bool(p, "dnssec"));
        if (p.containsKey("allow_all_destinations") || p.containsKey("allow_internal") || p.containsKey("deny_destination")
                || p.containsKey("connect_port") || p.containsKey("connect_any_port") || p.containsKey("connect_udp_port")
                || p.containsKey("connect_udp_any_port") || p.containsKey("connect_ip_literals")) {
            DestinationPolicy.Builder policy = DestinationPolicy.builder().permitAll(bool(p, "allow_all_destinations"));
            if (p.containsKey("allow_internal")) {
                for (String entry : HostRules.split(p.getProperty("allow_internal"))) {
                    if (entry.isBlank()) continue;
                    if (DestinationPolicy.isAddressOrCidr(entry.strip())) policy.allow(entry.strip());
                    else policy.allowHost(entry.strip());
                }
            }
            if (p.containsKey("deny_destination")) {
                for (String entry : HostRules.split(p.getProperty("deny_destination"))) {
                    if (entry.isBlank()) continue;
                    if (DestinationPolicy.isAddressOrCidr(entry.strip())) policy.deny(entry.strip());
                    else policy.denyHost(entry.strip());
                }
            }
            if (p.containsKey("connect_port")) {
                for (String entry : HostRules.split(p.getProperty("connect_port"))) {
                    if (!entry.isBlank()) policy.connectPorts(entry);
                }
            }
            if (p.containsKey("connect_udp_port")) {
                for (String entry : HostRules.split(p.getProperty("connect_udp_port"))) {
                    if (!entry.isBlank()) policy.connectUdpPorts(entry);
                }
            }
            policy.connectAnyPort(bool(p, "connect_any_port"));
            policy.connectUdpAnyPort(bool(p, "connect_udp_any_port"));
            policy.connectIpLiterals(bool(p, "connect_ip_literals"));
            withDestinationPolicy(policy.build());
        }
        if (p.containsKey("stats_prefix")) {
            withStats(StatsRegistry.builder().prefix(p.getProperty("stats_prefix")).build());
        } else if (bool(p, "metrics")) {
            withMetrics(true);
        }
        if (bool(p, "dnssec") && p.containsKey("dnssec_resolver")) {
            withServerResolver(DnssecHostResolver.builder().resolver(p.getProperty("dnssec_resolver")).build());
        }
        if (p.containsKey("activity_log_format")) {
            plusActivityTracker(ActivityLogger.builder().showQueryValues(logQueryValues).format(LogFormat.valueOf(
                    p.getProperty("activity_log_format").strip().toUpperCase(Locale.ROOT))).build());
        }
        if (p.containsKey("access_log") || p.containsKey("access_log_format") || p.containsKey("access_log_json")
                || p.containsKey("access_log_filter")) {
            if (p.containsKey("access_log_format") && p.containsKey("access_log_json")) {
                throw new IllegalArgumentException("access_log_format and access_log_json are exclusive");
            }
            ActivityLogger.Builder logger = ActivityLogger.builder().showQueryValues(logQueryValues);
            if (p.containsKey("access_log_format")) logger.format(LogFormat.parse(p.getProperty("access_log_format")));
            if (p.containsKey("access_log_json")) {
                logger.format(org.microproxy.extras.AccessLogFormat.envoyJson(p.getProperty("access_log_json")));
            }
            if (p.containsKey("access_log_filter")) {
                logger.filter(org.microproxy.extras.AccessLogFilter.parse(p.getProperty("access_log_filter")));
            }
            // Flushed line by line: a file left open until the process exits loses nothing.
            if (p.containsKey("access_log")) {
                logger.sink(org.microproxy.extras.AccessLogWriter.of(p.getProperty("access_log")));
            }
            plusActivityTracker(logger.build());
        }
        if (p.containsKey("fault_delay") || p.containsKey("fault_abort") || p.containsKey("fault_header_control")) {
            org.microproxy.extras.FaultInjection.Builder faults = org.microproxy.extras.FaultInjection.builder();
            if (p.containsKey("fault_delay")) faults.delay(p.getProperty("fault_delay"));
            if (p.containsKey("fault_abort")) faults.abort(p.getProperty("fault_abort"));
            if (p.containsKey("fault_header_control")) faults.headerControl(bool(p, "fault_header_control"));
            // Before the other filters; a concurrency limiter from max_concurrent_per_client goes before it.
            withFiltersSource(HttpFiltersChain.of(faults.build(), filtersSource));
        }
        if (p.containsKey("max_concurrent_per_client")) {
            int n = Integer.parseInt(p.getProperty("max_concurrent_per_client").strip());
            if (n <= 0) throw new IllegalArgumentException("max_concurrent_per_client must be positive: " + n);
            // Before the other filters, so they do no work for refused requests.
            withFiltersSource(HttpFiltersChain.of(ConcurrencyLimiter.builder().permits(n).build(), filtersSource));
        }
        if (p.containsKey("local_rate_limit")) {
            // After the other filters (the launcher moves it after its scripts too), so a filter
            // can compute the key it reads.
            plusFiltersSource(org.microproxy.extras.LocalRateLimiter.parse(p.getProperty("local_rate_limit"))
                    .shadow(bool(p, "local_rate_limit_shadow")).build());
        } else if (bool(p, "local_rate_limit_shadow")) {
            throw new IllegalArgumentException("local_rate_limit_shadow needs local_rate_limit");
        }
        if (p.containsKey("ext_authz")) {
            ExternalAuthorization.Builder authz = ExternalAuthorization.builder().set("service", p.getProperty("ext_authz"))
                    .destinationPolicy(destinationPolicy);
            for (String name : ExternalAuthorization.Builder.SETTINGS) {
                if (p.containsKey("ext_authz_" + name)) authz.set(name, p.getProperty("ext_authz_" + name));
            }
            // After a concurrency limiter, before the other filters, so they do no work for refused requests.
            withFiltersSource(authz.build().placeIn(filtersSource));
        } else {
            for (String name : ExternalAuthorization.Builder.SETTINGS) {
                if (p.containsKey("ext_authz_" + name)) {
                    throw new IllegalArgumentException("ext_authz_" + name + " needs ext_authz");
                }
            }
        }
        if (p.containsKey("log_http")) {
            String level = p.getProperty("log_http").strip();
            String format = p.getProperty("log_http_format", "text").strip();
            HttpLogger.Builder builder;
            try {
                builder = HttpLogger.builder().showQueryValues(logQueryValues)
                        .level(HttpLogger.Level.valueOf(level.toUpperCase(Locale.ROOT)))
                        .format(HttpLogger.Format.valueOf(format.toUpperCase(Locale.ROOT)));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("unknown log_http=" + level + " or log_http_format=" + format
                        + "; expected basic, headers or body, and text or json");
            }
            if (p.containsKey("proto_descriptors")) {
                Path descriptors = Path.of(p.getProperty("proto_descriptors").strip());
                try {
                    builder.contentViews(ContentViews.defaults().withSchema(ProtoSchema.load(descriptors)));
                } catch (IOException e) {
                    throw new IllegalArgumentException("proto_descriptors=" + descriptors + ": " + e.getMessage(), e);
                }
            }
            if (p.containsKey("log_http_view")) {
                builder.contentView(p.getProperty("log_http_view").strip());
            } else if (p.containsKey("proto_descriptors")) {
                builder.contentView(ContentViews.AUTO);
            }
            HttpLogger logger = builder.build();
            // First among the filters, so it sees requests as clients sent them.
            withFiltersSource(HttpFiltersChain.of(logger, filtersSource));
        }
        if (bool(p, "compress_responses")) {
            ResponseCompressor.Builder compressor = ResponseCompressor.builder();
            if (p.containsKey("compress_responses_min_length")) {
                compressor.minContentLength(Integer.parseInt(p.getProperty("compress_responses_min_length").strip()));
            }
            if (p.containsKey("compress_responses_codings")) {
                compressor.codings(p.getProperty("compress_responses_codings").split(","));
            }
            // After the other filters from this file, so it compresses bodies they have finished with.
            plusFiltersSource(compressor.build());
        } else if (p.containsKey("compress_responses_min_length")) {
            throw new IllegalArgumentException("compress_responses_min_length needs compress_responses=true");
        } else if (p.containsKey("compress_responses_codings")) {
            throw new IllegalArgumentException("compress_responses_codings needs compress_responses=true");
        }
        if (p.containsKey("cache_dir") || p.containsKey("cache_memory_mb") || bool(p, "offline")) {
            HttpCache.Builder cache = HttpCache.builder().offline(bool(p, "offline")).shared(!bool(p, "cache_single_user"));
            if (p.containsKey("cache_harmless_headers")) {
                cache.harmlessFields(p.getProperty("cache_harmless_headers").split(","));
            }
            if (p.containsKey("cache_dir")) {
                long mb = Long.parseLong(p.getProperty("cache_max_mb", "1024").strip());
                try {
                    cache.store(new DiskCacheStore(
                            Path.of(p.getProperty("cache_dir").strip()), mb << 20));
                } catch (IOException e) {
                    throw new UncheckedIOException("cannot open cache_dir", e);
                }
            } else if (p.containsKey("cache_memory_mb")) {
                cache.store(new MemoryCacheStore(
                        Long.parseLong(p.getProperty("cache_memory_mb").strip()) << 20));
            }
            if (p.containsKey("cache_max_entry_mb")) {
                cache.maxEntrySize(Integer.parseInt(p.getProperty("cache_max_entry_mb").strip()) << 20);
            }
            withHttpCache(cache.build());
        } else if (bool(p, "cache_single_user")) {
            throw new IllegalArgumentException("cache_single_user needs cache_dir or cache_memory_mb");
        } else if (p.containsKey("cache_harmless_headers")) {
            throw new IllegalArgumentException("cache_harmless_headers needs cache_dir or cache_memory_mb");
        }
        if (p.containsKey("drain_time")) withDrainTime(Duration.ofSeconds(Long.parseLong(p.getProperty("drain_time").strip())));
        if (p.containsKey("drain_strategy")) withDrainStrategy(DrainStrategy.parse(p.getProperty("drain_strategy")));
        if (p.containsKey("health_check_path")) {
            withHealthCheckPath(p.getProperty("health_check_path").strip(), bool(p, "health_check_pass_through"));
        }
        if (p.containsKey("admin_port")) {
            withAdmin(new InetSocketAddress(DefaultHttpProxyServer.loopback(),
                    Integer.parseInt(p.getProperty("admin_port").strip())));
        }
        if (p.containsKey("admin_address")) withAdmin(parseAddress(p.getProperty("admin_address")));
        if (p.containsKey("admin_token")) withAdminToken(p.getProperty("admin_token").strip());
        if (p.containsKey("admin_insecure")) withAdminInsecure(bool(p, "admin_insecure"));
        if (p.containsKey("stats_port")) {
            withStatsListener(statsPort(Integer.parseInt(p.getProperty("stats_port").strip())));
        }
        if (p.containsKey("stats_address")) withStatsListener(parseAddress(p.getProperty("stats_address")));
        if (p.containsKey("stats_paths")) {
            withStatsListenerPaths(org.microproxy.Launcher.statsPaths(p.getProperty("stats_paths")));
        }
        applyOverloadProperties(p);
        if (p.containsKey("mirror")) withRequestMirror(org.microproxy.extras.RequestMirror.of(p.getProperty("mirror")));
        long read = Long.parseLong(p.getProperty("throttle_read_bytes_per_second", "0").strip());
        long write = Long.parseLong(p.getProperty("throttle_write_bytes_per_second", "0").strip());
        withThrottling(read, write);
    }

    /**
     * The overload manager's keys: {@code overload.heap_max}, {@code overload.connections}, {@code
     * overload.max_active_requests}, {@code overload.action.<action>} for each action, {@code
     * overload.refresh_interval}, {@code overload.fail_readiness} and {@code
     * overload.timer_minimum.<timer>} for each timer; they add to an overload manager set already.
     */
    private void applyOverloadProperties(Properties p) {
        org.microproxy.OverloadManager.Builder b = null;
        if (p.containsKey("overload.heap_max")) {
            b = overloadBuilder(b).heapMonitor(p.getProperty("overload.heap_max"));
        }
        if (p.containsKey("overload.connections") && bool(p, "overload.connections")) {
            b = overloadBuilder(b).connectionsMonitor();
        }
        if (p.containsKey("overload.max_active_requests")) {
            b = overloadBuilder(b).activeRequestsMonitor(Long.parseLong(p.getProperty("overload.max_active_requests").strip()));
        }
        for (org.microproxy.OverloadAction action : org.microproxy.OverloadAction.values()) {
            String key = "overload.action." + action.shortName();
            if (p.containsKey(key)) {
                b = overloadBuilder(b).action(action, org.microproxy.OverloadManager.Trigger.parse(p.getProperty(key)));
            }
        }
        if (p.containsKey("overload.refresh_interval")) {
            b = overloadBuilder(b).refreshInterval(
                    Duration.ofMillis(Long.parseLong(p.getProperty("overload.refresh_interval").strip())));
        }
        if (p.containsKey("overload.fail_readiness")) {
            b = overloadBuilder(b).failReadinessOnStopAcceptingRequests(bool(p, "overload.fail_readiness"));
        }
        for (org.microproxy.OverloadManager.Timer timer : org.microproxy.OverloadManager.Timer.values()) {
            String key = "overload.timer_minimum." + timer.shortName();
            if (p.containsKey(key)) {
                b = overloadBuilder(b).timerMinimum(timer, org.microproxy.OverloadManager.TimerMinimum.parse(p.getProperty(key)));
            }
        }
        if (b == null) return;
        try {
            withOverloadManager(b.build());
        } catch (IllegalStateException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
    }

    private org.microproxy.OverloadManager.Builder overloadBuilder(org.microproxy.OverloadManager.Builder b) {
        if (b != null) return b;
        return overloadManager == null ? org.microproxy.OverloadManager.builder() : overloadManager.toBuilder();
    }

    /** Adds the files that {@code key} lists, separated by commas. */
    private static void paths(Properties p, String key, List<Path> files) {
        for (String file : p.getProperty(key, "").split(",")) {
            if (!file.isBlank()) files.add(Path.of(file.strip()));
        }
    }

    private static boolean bool(Properties p, String key) {
        String v = p.getProperty(key, "").strip();
        return v.equalsIgnoreCase("true") || v.equalsIgnoreCase("on") || v.equals("1");
    }

    /**
     * {@return where {@code --stats-port} listens: {@code port} of 127.0.0.1} It is that address even
     * where Java prefers IPv6, whose loopback the documentation and scrapers do not name.
     *
     * @param port the port
     */
    public static InetSocketAddress statsPort(int port) {
        try {
            return new InetSocketAddress(java.net.InetAddress.getByAddress(new byte[] {127, 0, 0, 1}), port);
        } catch (java.net.UnknownHostException e) {
            throw new AssertionError(e); // of an address of four bytes
        }
    }

    static InetSocketAddress parseAddress(String text) {
        String t = text.strip();
        if (t.endsWith(":0")) {
            // Port 0 (any free port) is fine for listening, though not in a request's authority.
            String host = t.substring(0, t.length() - 2);
            if (host.startsWith("[") || host.indexOf(':') < 0) {
                return new InetSocketAddress(HostAndPort.parse(host, 8080).host(), 0);
            }
        }
        HostAndPort hp = HostAndPort.parse(t, 8080);
        return new InetSocketAddress(hp.host(), hp.port());
    }

    InetSocketAddress address() {
        if (requestedAddress != null) return requestedAddress;
        return allowLocalOnly
                ? new InetSocketAddress(DefaultHttpProxyServer.loopback(), port)
                : new InetSocketAddress(port);
    }

    /**
     * Where anyone who can connect could use this proxy without a login: the listen address, which the UDP listeners
     * share, or null. A reverse proxy or a relay reaches the servers of its configuration only, so it is none. An
     * agent's requests come through its tunnels; a listener beyond loopback would be a way round the relay.
     *
     * @param publicClientCa whether anybody can get a certificate from the CA of the listener's clients
     */
    InetSocketAddress openAddress(boolean publicClientCa) {
        if (relay != null || agent == null && (reverseProxy != null || reverseRoutes != null)) return null;
        InetSocketAddress address = listenAddress();
        boolean loopback = address.getAddress() != null && address.getAddress().isLoopbackAddress();
        return loopback || clientsLogIn(publicClientCa) ? null : address;
    }

    /** The address a proxy with these settings is to listen on. */
    InetSocketAddress listenAddress() {
        DefaultHttpProxyServerBootstrap started = this;
        if (agent != null) {
            started = copy();
            started.agentDefaults(); // as start() does: without a port an agent listens on loopback
        }
        return started.address();
    }

    /** Whether every client has to show who it is, before anything is sent for it. The checks that count are here. */
    private boolean clientsLogIn(boolean publicClientCa) {
        if (groups != null) return true; // or go to the servers of a group only, whose name they ask for
        if (proxyAuthenticator != null) return true; // a script's too, which refuses once a reload takes the hook away
        // (A listener whose TLS needs a certificate serves nothing without: no SOCKS, no plain HTTP, no transparent QUIC.)
        if (sslContextSource instanceof org.microproxy.tls.CertificateFiles files && files.requiresClientCertificate()
                && !publicClientCa) {
            return true;
        }
        var authorization = org.microproxy.extras.ExternalAuthorization.find(filtersSource);
        return authorization != null && !authorization.failureModeAllow();
    }

    /** Whether to start although anyone who can connect may use the proxy ({@code --allow-open-proxy}). */
    public void allowOpenProxy(boolean allow) {
        this.allowOpenProxy = allow;
    }

    /**
     * Refuses settings that make an open proxy, unless they say that it is meant ({@link
     * SecurityWarnings} tells of it then). The launcher asks before it starts a proxy; code that
     * embeds one decides by itself.
     *
     * @throws IllegalStateException if anyone who can connect could use the proxy, naming the ways out
     */
    public void refuseOpenProxy() {
        InetSocketAddress open = openAddress(sslContextSource instanceof org.microproxy.tls.CertificateFiles files
                && files.requiresClientCertificate() && files.clientCaIsPublic());
        if (open == null || allowOpenProxy) return;
        String who = "anyone who can reach " + AdminServer.hostPort(open);
        throw new IllegalStateException(agent != null
                ? who + " could use this agent's backend without the relay's login: leave out --port and --address,"
                        + " or --server, or add --allow-open-proxy (allow_open_proxy=true) if that is meant"
                : who + " could use this proxy without a login" + (requiresClientCertificates()
                        ? " (a certificate from the public CA of --listener-client-ca can be had by anybody)" : "")
                        + ": add --proxy-auth-file <file>, with --listener-cert and --listener-key so that no password"
                        + " crosses the network in clear text, or leave out --server and --address to listen on loopback, or"
                        + " add --allow-open-proxy (allow_open_proxy=true) if that is meant");
    }

    @Override
    public HttpProxyServerBootstrap withName(String name) {
        this.name = Objects.requireNonNull(name);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAddress(InetSocketAddress address) {
        this.requestedAddress = address;
        if (address != null) this.port = address.getPort();
        if (address != null) this.listenerGiven = true;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withPort(int port) {
        this.port = port;
        this.requestedAddress = null;
        this.listenerGiven = true;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAllowLocalOnly(boolean allowLocalOnly) {
        this.allowLocalOnly = allowLocalOnly;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withSslContextSource(SslContextSource sslContextSource) {
        this.sslContextSource = sslContextSource;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAuthenticateSslClients(boolean authenticateSslClients) {
        this.authenticateSslClients = authenticateSslClients;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withProxyAuthenticator(ProxyAuthenticator proxyAuthenticator) {
        this.proxyAuthenticator = proxyAuthenticator;
        return this;
    }

    @Override
    public ChainedProxyManager getChainProxyManager() {
        return chainProxyManager;
    }

    @Override
    public HttpProxyServerBootstrap withChainProxyManager(ChainedProxyManager chainProxyManager) {
        this.chainProxyManager = chainProxyManager;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withManInTheMiddle(MitmManager mitmManager) {
        this.mitmManager = mitmManager;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHttpCache(HttpCache cache) {
        this.httpCache = cache;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withRequestMirror(org.microproxy.extras.RequestMirror mirror) {
        this.requestMirror = mirror;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withStats(StatsRegistry registry) {
        this.stats = Objects.requireNonNull(registry, "registry");
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMetrics(boolean enabled) {
        if (!enabled) {
            stats = StatsRegistry.NOOP;
        } else if (!stats.enabled()) {
            stats = StatsRegistry.create();
        }
        return this;
    }

    @Override
    public StatsRegistry getStats() {
        return stats;
    }

    @Override
    public HttpProxyServerBootstrap withTracer(FlowTracer tracer) {
        this.tracer = Objects.requireNonNull(tracer, "tracer");
        return this;
    }

    @Override
    public FlowTracer getTracer() {
        return tracer;
    }

    @Override
    public HttpFiltersSource getFiltersSource() {
        return filtersSource;
    }

    @Override
    public HttpProxyServerBootstrap plusFiltersSource(HttpFiltersSource filtersSource) {
        this.filtersSource = HttpFiltersChain.of(this.filtersSource, filtersSource);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withFiltersSource(HttpFiltersSource filtersSource) {
        this.filtersSource = Objects.requireNonNullElseGet(filtersSource, HttpFiltersSourceAdapter::new);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withFailureResponder(FailureResponder responder) {
        this.failureResponder = responder;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withTransparent(boolean transparent) {
        this.transparent = transparent;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withTransparentTlsPort(int port) {
        if (port < 1 || port > 65535) throw new IllegalArgumentException("invalid port: " + port);
        this.transparentTlsPort = port;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withTransparentQuicPort(int port) {
        if (port < 0 || port > 65535) throw new IllegalArgumentException("invalid port: " + port);
        this.transparentQuicPort = port;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withIgnoreHosts(String... patterns) {
        List<String> rules = List.of(patterns);
        HostRules.compile(rules);
        this.ignoreHosts = rules;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAllowHosts(String... patterns) {
        List<String> rules = List.of(patterns);
        HostRules.compile(rules);
        this.allowHosts = rules;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withTcpHosts(String... patterns) {
        List<String> rules = List.of(patterns);
        HostRules.compile(rules);
        this.tcpHosts = rules;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withQuicHosts(String... patterns) {
        List<String> rules = List.of(patterns);
        HostRules.compile(rules);
        this.quicHosts = rules;
        return this;
    }

    /**
     * The UDP ports of a comma-separated list ({@code 443,8443}), as {@code masque_quic_ports} and
     * {@code --masque-quic-ports} give them; {@code any} (or nothing) for every port.
     *
     * @throws IllegalArgumentException if an entry is not a port
     */
    static int[] parsePorts(String list) {
        String trimmed = list.strip();
        if (trimmed.isEmpty() || trimmed.equalsIgnoreCase("any")) return new int[0];
        String[] parts = trimmed.split(",");
        int[] ports = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            try {
                ports[i] = Integer.parseInt(parts[i].strip());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("not a UDP port: " + parts[i].strip());
            }
        }
        return ports;
    }

    @Override
    public HttpProxyServerBootstrap withReverseProxy(ReverseProxyMode mode) {
        this.reverseProxy = mode;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withReverseRoutes(org.microproxy.ReverseRoutes routes) {
        this.reverseRoutes = routes;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withJwtProviders(org.microproxy.JwtProvider... providers) {
        java.util.Set<String> names = new java.util.TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (org.microproxy.JwtProvider p : providers) {
            if (!names.add(p.name())) throw new IllegalArgumentException("two JWT providers are named " + p.name());
        }
        this.jwtProviders = List.of(providers);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withJwtBypassCorsPreflight(boolean bypass) {
        this.jwtBypassCorsPreflight = bypass;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withRelay(RelayOptions options) {
        this.relay = options;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAgent(AgentOptions options) {
        this.agent = options;
        return this;
    }

    /**
     * Sets up an agent's server ({@link #withAgent}) before it starts: a reverse proxy to the
     * agent's target, whose listener serves HTTP/2 with prior knowledge alone (the tunnels' streams
     * come in as h2c inside the TLS the agent dialed), offers HTTP/2 to TLS backends unless told
     * not to (so gRPC crosses), and listens on {@code 127.0.0.1} on any free port unless a port or
     * address was given: the backend is served through the relay, not on a public port. A
     * configuration an agent cannot have (TLS on the listener, SOCKS, transparent mode, a {@code
     * tcp://} target, PROXY protocol, no http2-codec module) is left as it is, for the server's
     * checks to refuse.
     */
    void agentDefaults() {
        if (agent == null) return;
        if (agent.target() != null && reverseProxy == null) reverseProxy = agent.target();
        if (sslContextSource != null || socksServer || socksDetection || transparent
                || reverseProxy != null && reverseProxy.rawTcp() || !Http2Support.available()
                || proxyProtocolMode != ProxyProtocolMode.OFF) {
            return;
        }
        http2CleartextOnly = true;
        if (http2Upstream == null) http2Upstream = true;
        if (!listenerGiven) {
            requestedAddress = new InetSocketAddress(DefaultHttpProxyServer.loopback(), 0);
            port = 0;
        }
    }

    @Override
    public HttpProxyServerBootstrap withSocksServer(boolean socks) {
        this.socksServer = socks;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withSocksDetection(boolean detect) {
        this.socksDetection = detect;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withKeepHostHeader(boolean keep) {
        this.keepHostHeader = keep;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withNormalizePath(boolean normalize) {
        this.normalizePath = normalize;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMergeSlashes(boolean merge) {
        this.mergeSlashes = merge;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction action) {
        this.pathWithEscapedSlashesAction = Objects.requireNonNull(action, "action");
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withIdleConnectionTimeout(int idleConnectionTimeoutInSeconds) {
        return withIdleConnectionTimeout(Duration.ofSeconds(Math.max(0, idleConnectionTimeoutInSeconds)));
    }

    @Override
    public HttpProxyServerBootstrap withIdleConnectionTimeout(Duration idleConnectionTimeout) {
        this.idleConnectionTimeout = idleConnectionTimeout == null ? Duration.ZERO : Durations.capped(idleConnectionTimeout);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withConnectTimeout(int connectTimeoutMs) {
        this.connectTimeoutMs = connectTimeoutMs;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHappyEyeballs(boolean enabled) {
        this.happyEyeballs = enabled;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHappyEyeballsDelay(Duration delay) {
        // (RFC 8305 section 5: "MUST have a lower bound", 10 ms. The most is far beyond any use.)
        if (delay.compareTo(Duration.ofMillis(10)) < 0 || delay.compareTo(Duration.ofHours(1)) > 0) {
            throw new IllegalArgumentException("the Happy Eyeballs delay is 10 ms to an hour, got: " + delay.toMillis() + " ms");
        }
        this.happyEyeballsDelay = delay;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withUpstreamReceiveBufferSize(int bytes) {
        this.socketBuffers = socketBuffers.withUpstreamReceive(bytes);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withUpstreamSendBufferSize(int bytes) {
        this.socketBuffers = socketBuffers.withUpstreamSend(bytes);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withClientSendBufferSize(int bytes) {
        this.socketBuffers = socketBuffers.withClientSend(bytes);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withFitMemoryLimit(boolean fit) {
        this.fitMemoryLimit = fit;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withClientReceiveBufferSize(int bytes) {
        this.socketBuffers = socketBuffers.withClientReceive(bytes);
        return this;
    }

    /**
     * {@code backoff} with the budget {@code chained_proxy_backoff_budget_ms} names: a positive
     * number of milliseconds, or {@code unlimited} for none ({@link RetryBackoff#unbudgeted()}).
     */
    static RetryBackoff backoffBudget(RetryBackoff backoff, String value) {
        String v = value.strip();
        if (v.equalsIgnoreCase("unlimited")) return backoff.unbudgeted();
        long ms;
        try {
            ms = Long.parseLong(v);
        } catch (NumberFormatException e) {
            ms = 0;
        }
        if (ms <= 0) {
            throw new IllegalArgumentException(
                    "chained_proxy_backoff_budget_ms needs a positive number of milliseconds or unlimited, got: " + value);
        }
        return backoff.withBudget(Duration.ofMillis(ms));
    }

    @Override
    public HttpProxyServerBootstrap withLittleProxyCompatibility(boolean compatible) {
        this.littleProxyCompatibility = compatible;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withTlsHandshakeTimeout(Duration timeout) {
        if (timeout.isNegative()) throw new IllegalArgumentException("negative TLS handshake timeout");
        this.tlsHandshakeTimeout = Durations.capped(timeout);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withRequestHeadTimeout(Duration timeout) {
        allProtocolsPolicy.requestHeadTimeout(timeout);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxRequestsPerConnection(int max) {
        allProtocolsPolicy.maxRequestsPerConnection(max);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxConnectionDuration(Duration duration) {
        allProtocolsPolicy.maxConnectionDuration(duration);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withDrainTimeout(Duration timeout) {
        allProtocolsPolicy.drainTimeout(timeout);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withRequestTimeout(Duration timeout) {
        allProtocolsPolicy.requestTimeout(timeout);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withStreamIdleTimeout(Duration timeout) {
        allProtocolsPolicy.streamIdleTimeout(timeout);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxStreamDuration(Duration duration) {
        allProtocolsPolicy.maxStreamDuration(duration);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxHeadersCount(int max) {
        allProtocolsPolicy.maxHeadersCount(max);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxRequestHeadersKb(int kib) {
        allProtocolsPolicy.maxRequestHeadersKb(kib);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction action) {
        allProtocolsPolicy.headersWithUnderscoresAction(action);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withChainedProxyRetryBackoff(RetryBackoff backoff) {
        chainedProxyBackoff = backoff == null ? RetryBackoff.none() : backoff;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withStrippedRequestHeaders(String... names) {
        strippedRequestHeaders.clear();
        return plusStrippedRequestHeaders(names);
    }

    @Override
    public HttpProxyServerBootstrap plusStrippedRequestHeaders(String... names) {
        for (String name : names) {
            String n = Objects.requireNonNull(name, "header name").strip();
            if (n.isEmpty()) continue;
            if (!n.chars().allMatch(c -> c > ' ' && c < 127 && "\"(),/:;<=>?@[\\]{}".indexOf(c) < 0)) {
                throw new IllegalArgumentException("not a header name: " + n);
            }
            strippedRequestHeaders.putIfAbsent(n.toLowerCase(Locale.ROOT), n);
        }
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAltSvcH3Stripping(boolean strip) {
        this.altSvcH3Stripping = strip;
        return this;
    }

    /**
     * Whether HTTP/3 alternatives are removed from Alt-Svc for clients of the explicit proxy: as
     * configured, else whenever traffic is intercepted or the proxy is transparent, where a client
     * moving to QUIC would bypass it.
     */
    boolean stripsAltSvcH3() {
        return altSvcH3Stripping != null ? altSvcH3Stripping : mitmManager != null || transparent;
    }

    /**
     * Whether HTTP/3 alternatives are removed from Alt-Svc for clients whose traffic was redirected
     * to the proxy (transparent TLS, HTTP routed by Host, transparent QUIC): as for the explicit
     * proxy's, except that by default, with a transparent QUIC listener, the QUIC such clients move
     * to reaches the proxy too.
     */
    boolean stripsAltSvcH3ForTransparent() {
        return altSvcH3Stripping != null ? altSvcH3Stripping : stripsAltSvcH3() && transparentQuicPort < 0;
    }

    @Override
    public HttpProxyServerBootstrap withHttp2(boolean enabled) {
        this.http2 = enabled;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHttp2Upstream(boolean enabled) {
        this.http2Upstream = enabled;
        return this;
    }

    /**
     * Whether intercepted TLS and the TLS listener offer clients HTTP/2: as configured, else
     * whenever the http2-codec module is present.
     */
    boolean offersHttp2() {
        return http2 != null ? http2 : Http2Support.available();
    }

    /**
     * Whether TLS connections to servers offer HTTP/2: as configured, else whenever the
     * http2-codec module is present.
     */
    boolean offersHttp2Upstream() {
        return http2Upstream != null ? http2Upstream : Http2Support.available();
    }

    @Override
    public HttpProxyServerBootstrap withHttp2Cleartext(boolean enabled) {
        this.http2Cleartext = enabled;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHttp2CleartextOnly(boolean enabled) {
        this.http2CleartextOnly = enabled;
        return this;
    }

    @Override
    public Http2Options getHttp2Options() {
        return http2Options;
    }

    @Override
    public HttpProxyServerBootstrap withHttp2Options(Http2Options options) {
        this.http2Options = options == null ? Http2Options.DEFAULT : options;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHttp3(boolean enabled) {
        this.http3 = enabled;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withConnectUdp(boolean enabled) {
        this.connectUdp = enabled;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHttp3Upstream(boolean enabled) {
        this.http3Upstream = enabled;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHttp3UpstreamHosts(String... patterns) {
        List<String> rules = List.of(patterns);
        HostRules.compile(rules);
        this.http3UpstreamHosts = rules;
        return this;
    }

    @Override
    public Http3Options getHttp3Options() {
        return http3Options;
    }

    @Override
    public HttpProxyServerBootstrap withHttp3Options(Http3Options options) {
        this.http3Options = options == null ? Http3Options.DEFAULT : options;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withFrameInterceptor(FrameInterceptor interceptor) {
        this.frameInterceptor = interceptor;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHookFailureModeAllow(boolean allow) {
        this.hookFailureModeAllow = allow;
        return this;
    }

    @Override
    public FrameInterceptor getFrameInterceptor() {
        return frameInterceptor;
    }

    @Override
    public HttpProxyServerBootstrap withScriptCallObserver(ScriptCallObserver observer) {
        this.scriptCallObserver = observer;
        return this;
    }

    @Override
    public ScriptCallObserver getScriptCallObserver() {
        return scriptCallObserver;
    }

    @Override
    public HttpProxyServerBootstrap withTcpInterceptor(TcpInterceptor interceptor) {
        this.tcpInterceptor = interceptor;
        return this;
    }

    @Override
    public TcpInterceptor getTcpInterceptor() {
        return tcpInterceptor;
    }

    @Override
    public HttpProxyServerBootstrap withUdpInterceptor(UdpInterceptor interceptor) {
        this.udpInterceptor = interceptor;
        return this;
    }

    @Override
    public UdpInterceptor getUdpInterceptor() {
        return udpInterceptor;
    }

    @Override
    public HttpProxyServerBootstrap withQuicInterceptor(QuicInterceptor interceptor) {
        this.quicInterceptor = interceptor;
        return this;
    }

    @Override
    public QuicInterceptor getQuicInterceptor() {
        return quicInterceptor;
    }

    @Override
    public HttpProxyServerBootstrap withQuicFraming(QuicFraming framing) {
        this.quicFraming = Objects.requireNonNull(framing, "framing");
        return this;
    }

    @Override
    public QuicFraming getQuicFraming() {
        return quicFraming;
    }

    @Override
    public HttpProxyServerBootstrap withTlsProtocols(String... protocols) {
        List<String> chosen = new ArrayList<>();
        for (String protocol : protocols) {
            String p = Objects.requireNonNull(protocol, "protocol").strip();
            if (!p.isEmpty() && !chosen.contains(p)) chosen.add(p);
        }
        this.tlsProtocols = List.copyOf(chosen);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withTlsRetryWithoutSni(boolean retry) {
        allProtocolsPolicy.tlsRetryWithoutSni(retry);
        return this;
    }

    /** Whether TLS with a server that rejects its SNI is retried without it, for HTTP/1 clients. */
    boolean retriesTlsWithoutSni() {
        return effectivePolicy(1).tlsRetryWithoutSni().orElseThrow();
    }

    /** The layer of protocol policy {@code scope} names: "" for all protocols, "http1." and so on. */
    ProtocolPolicy.Builder policyLayer(String scope) {
        return switch (scope) {
            case "" -> allProtocolsPolicy;
            case "http1." -> http1Policy;
            case "http2." -> http2Policy;
            case "http3." -> http3Policy;
            default -> throw new IllegalArgumentException("no protocol " + scope);
        };
    }

    @Override
    public HttpProxyServerBootstrap onAllProtocols(Consumer<ProtocolPolicy.Builder> policy) {
        policy.accept(allProtocolsPolicy);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap onHttp1(Consumer<Http1PolicyBuilder> policy) {
        policy.accept(http1Policy);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap onHttp2(Consumer<ProtocolPolicy.Builder> policy) {
        policy.accept(http2Policy);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap onHttp3(Consumer<ProtocolPolicy.Builder> policy) {
        policy.accept(http3Policy);
        return this;
    }

    /**
     * The policy of clients of HTTP major version {@code version}, every field set: the
     * protocol's own layer, over the one for all protocols, over the protocol's defaults
     * (LittleProxy's for HTTP/1 with compatibility on). HTTP/1's {@code allow_chunked_length}
     * falls back to {@link #withAllowChunkedLength}.
     */
    ProtocolPolicy effectivePolicy(int version) {
        ProtocolPolicy own = switch (version) {
            case 1 -> http1Policy.build();
            case 2 -> http2Policy.build();
            case 3 -> http3Policy.build();
            default -> throw new IllegalArgumentException("HTTP/" + version);
        };
        ProtocolPolicy defaults = version == 1 && littleProxyCompatibility ? ProtocolPolicy.littleProxy()
                : ProtocolPolicy.defaults();
        ProtocolPolicy effective = own.orElse(allProtocolsPolicy.build()).orElse(defaults)
                .orElse(ProtocolPolicy.builder().headersWithUnderscoresAction(servesOwnOrigins()
                        ? HeadersWithUnderscoresAction.DROP_HEADER : HeadersWithUnderscoresAction.ALLOW).build());
        if (version == 1 && effective.allowChunkedLength().isEmpty()) {
            effective = effective.orElse(new Http1PolicyBuilder().allowChunkedLength(allowChunkedLength).build());
        }
        return effective;
    }

    /**
     * Whether clients take the proxy for the server: a reverse proxy or a relay, whose servers are
     * the operator's. A forward proxy's are anybody's. (An agent gets what its relay has judged.)
     */
    boolean servesOwnOrigins() {
        return reverseProxy != null || reverseRoutes != null || relay != null || servesInboundGroups();
    }

    /** Whether the connections are groups', by the server name each asks for. */
    boolean servesInboundGroups() {
        return groups != null && groupDirection == org.microproxy.GroupDirection.INBOUND;
    }

    /** {@code normalize_path} as it is in effect: a forward proxy leaves the paths of others' servers alone. */
    boolean normalizesPath() {
        return normalizePath != null ? normalizePath : servesOwnOrigins();
    }

    /** {@code merge_slashes} as it is in effect. */
    boolean mergesSlashes() {
        return mergeSlashes != null ? mergeSlashes : servesOwnOrigins();
    }

    /** {@code path_with_escaped_slashes_action} as it is in effect. */
    PathWithEscapedSlashesAction escapedSlashes() {
        if (pathWithEscapedSlashesAction != null) return pathWithEscapedSlashesAction;
        return servesOwnOrigins() ? PathWithEscapedSlashesAction.REJECT_REQUEST : PathWithEscapedSlashesAction.KEEP_UNCHANGED;
    }

    @Override
    public HttpProxyServerBootstrap withServerResolver(HostResolver serverResolver) {
        this.serverResolver = Objects.requireNonNull(serverResolver);
        return this;
    }

    /** {@return the destination policy the bootstrap has so far (for the launcher's flags to add to)} */
    public DestinationPolicy destinationPolicy() {
        return destinationPolicy;
    }

    @Override
    public HttpProxyServerBootstrap withDestinationPolicy(DestinationPolicy policy) {
        this.destinationPolicy = Objects.requireNonNull(policy, "policy");
        return this;
    }

    @Override
    public HttpProxyServerBootstrap plusActivityTracker(ActivityTracker activityTracker) {
        activityTrackers.add(Objects.requireNonNull(activityTracker));
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withThrottling(long readThrottleBytesPerSecond, long writeThrottleBytesPerSecond) {
        this.readThrottleBytesPerSecond = readThrottleBytesPerSecond;
        this.writeThrottleBytesPerSecond = writeThrottleBytesPerSecond;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withNetworkInterface(InetSocketAddress inetSocketAddress) {
        this.localAddress = inetSocketAddress;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxInitialLineLength(int maxInitialLineLength) {
        this.maxInitialLineLength = positive(maxInitialLineLength);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxHeaderSize(int maxHeaderSize) {
        this.maxHeaderSize = positive(maxHeaderSize);
        this.maxHeaderSizeSet = true;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxChunkSize(int maxChunkSize) {
        this.maxChunkSize = positive(maxChunkSize);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAllowRequestToOriginServer(boolean allowRequestToOriginServer) {
        this.allowRequestToOriginServer = allowRequestToOriginServer;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withTlsOrigination(boolean enabled) {
        this.tlsOrigination = enabled;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withProxyAlias(String alias) {
        if (alias != null) {
            boolean ok = !alias.isEmpty();
            for (int i = 0; ok && i < alias.length(); i++) {
                char c = alias.charAt(i);
                ok = c > ' ' && c < 127 && "\"(),;<=>?@[\\]{}".indexOf(c) < 0;
            }
            if (!ok) throw new IllegalArgumentException("not a Via pseudonym (a token or host:port): " + alias);
        }
        this.proxyAlias = alias;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap plusProtectedHeaders(String... names) {
        for (String name : names) {
            String n = Objects.requireNonNull(name, "header name").strip();
            if (n.isEmpty()) continue;
            ProtectedHeaders.check(n);
            protectedHeaders.putIfAbsent(n.toLowerCase(Locale.ROOT), n);
        }
        return this;
    }

    /** {@code decompress_requests} and the limits that go with it. */
    private void decompressRequests(Properties p) {
        RequestDecompression.Builder b = RequestDecompression.builder();
        boolean on = bool(p, "decompress_requests");
        for (String name : List.of("max_bytes", "max_ratio", "ignore_no_transform")) {
            String key = "decompress_requests_" + name;
            if (!p.containsKey(key)) continue;
            if (!on) throw new IllegalArgumentException(key + " needs decompress_requests=true");
            b.set(name, p.getProperty(key));
        }
        if (on) withRequestDecompression(b.build());
    }

    @Override
    public HttpProxyServerBootstrap withRequestDecompression(RequestDecompression decompression) {
        this.requestDecompression = decompression;
        return this;
    }

    @Override
    public RequestDecompression getRequestDecompression() {
        return requestDecompression;
    }

    @Override
    public HttpProxyServerBootstrap withAllowTrace(boolean allow) {
        this.allowTrace = allow;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAcceptProxyProtocol(boolean acceptProxyProtocol) {
        this.proxyProtocolMode = acceptProxyProtocol ? ProxyProtocolMode.REQUIRED : ProxyProtocolMode.OFF;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAcceptProxyProtocol(ProxyProtocolMode mode) {
        this.proxyProtocolMode = Objects.requireNonNull(mode, "mode");
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withProxyProtocolTrustedSources(String... sources) {
        this.proxyProtocolTrustedSources = ProxyProtocol.TrustedSources.parse(List.of(sources));
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withTrustedProxies(String... sources) {
        this.trustedProxies = ProxyProtocol.TrustedSources.parse(List.of(sources), "trusted proxy");
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withSharedClientAddresses(String... addresses) {
        this.sharedClientAddresses = ProxyProtocol.TrustedSources.parse(List.of(addresses), "shared client address");
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withTrustedProxyHeader(String header) {
        this.trustedProxyHeader = ClientAddresses.Header.parse(Objects.requireNonNull(header, "header"));
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withForwardedHeaders(org.microproxy.ForwardedHeadersAction action) {
        this.forwardedHeaders = Objects.requireNonNull(action, "action");
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withForwardedHost(boolean send) {
        this.forwardedHost = send;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withSendProxyProtocol(boolean sendProxyProtocol) {
        this.sendProxyProtocol = sendProxyProtocol;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHalfClosedClients(boolean keep) {
        this.halfClosedClients = keep;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAllowChunkedLength(boolean allow) {
        this.allowChunkedLength = allow;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxWebSocketFrameBufferSize(int maxBytes) {
        if (maxBytes < 0) throw new IllegalArgumentException("must not be negative: " + maxBytes);
        this.maxWebSocketFrameBufferSize = maxBytes;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxWebSocketMessageSize(int maxBytes) {
        if (maxBytes <= 0) throw new IllegalArgumentException("must be positive: " + maxBytes);
        this.maxWebSocketMessageSize = maxBytes;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withSharedServerConnectionPool(boolean useSharedServerConnectionPool) {
        this.sharedServerConnectionPool = useSharedServerConnectionPool;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withServerConnectionPoolType(ServerConnectionPoolType poolType) {
        this.serverConnectionPoolType = Objects.requireNonNull(poolType);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxConnectionsPerHost(int maxConnectionsPerHost) {
        this.maxConnectionsPerHost = positive(maxConnectionsPerHost);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxConnections(int maxConnections) {
        this.maxConnections = positive(maxConnections);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withGlobalDownstreamMaxConnections(int maxConnections) {
        this.globalDownstreamMaxConnections = nonNegativeLimit(maxConnections);
        this.sharedDownstreamLimits = null;
        this.sharedAgentLimits = null;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withCircuitBreakers(CircuitBreakers circuitBreakers) {
        this.circuitBreakers = Objects.requireNonNull(circuitBreakers, "circuitBreakers");
        this.circuitBreakersGiven = true;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxHeldBodyBytes(long bytes) {
        if (bytes < 0) throw new IllegalArgumentException("must not be negative (0 = no limit): " + bytes);
        this.maxHeldBodyBytes = bytes;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withMaxConnectionsPerClient(int maxConnections) {
        this.maxConnectionsPerClient = nonNegativeLimit(maxConnections);
        this.sharedDownstreamLimits = null;
        this.sharedAgentLimits = null;
        return this;
    }

    /** Whether the client connections have a limit, set by hand or worked out; for the launcher. */
    public boolean limitsClientConnections() {
        return globalDownstreamMaxConnections != 0;
    }

    private static int nonNegativeLimit(int v) {
        if (v < 0) throw new IllegalArgumentException("must not be negative (0 = no limit): " + v);
        return v;
    }

    @Override
    public CircuitBreakers getCircuitBreakers() {
        return circuitBreakers;
    }

    /**
     * {@code circuit_breakers} (the default thresholds), {@code circuit_breakers.<host>_<port>} (a
     * destination's), {@code circuit_breakers_proxy.<host>_<port>} (a chained proxy's) and {@code
     * circuit_breakers_cluster.<name>} (a reverse proxy's cluster as a whole), each
     * {@code max_connections=N,max_pending_requests=N,max_requests=N,max_retries=N} or {@code
     * unlimited} ({@link CircuitBreakers.Thresholds#parse}). A cluster's go to {@code routes}
     * instead, when it is not null, to be applied with the routes they are for.
     *
     * @throws IllegalArgumentException if a value is invalid, or a cluster's are given twice
     */
    private void applyCircuitBreakerProperties(Properties p, RouteSettings routes) {
        java.util.Set<String> clusters = new java.util.HashSet<>();
        CircuitBreakers breakers = circuitBreakers;
        if (p.containsKey("circuit_breakers")) {
            breakers = breakers.withDefaults(CircuitBreakers.Thresholds.parse(p.getProperty("circuit_breakers")));
        }
        for (String key : new java.util.TreeSet<>(p.stringPropertyNames())) {
            if (key.startsWith("circuit_breakers.")) {
                breakers = breakers.forHost(propertyHostAndPort(key, "circuit_breakers."),
                        CircuitBreakers.Thresholds.parse(p.getProperty(key)));
            } else if (key.startsWith("circuit_breakers_proxy.")) {
                breakers = breakers.forChainedProxy(propertyHostAndPort(key, "circuit_breakers_proxy."),
                        CircuitBreakers.Thresholds.parse(p.getProperty(key)));
            } else if (key.startsWith("circuit_breakers_cluster.")) {
                String name = key.substring("circuit_breakers_cluster.".length());
                if (!clusters.add(name.toLowerCase(java.util.Locale.ROOT))) {
                    throw new IllegalArgumentException(key + ": circuit breakers are given twice for the cluster "
                            + name + ", whose name is one whatever its case");
                }
                CircuitBreakers.Thresholds thresholds = CircuitBreakers.Thresholds.parse(p.getProperty(key));
                if (routes != null) {
                    // (Checked now, applied with the routes.)
                    CircuitBreakers.unlimited().forCluster(name, thresholds);
                    routes.fileClusterBreakers(name, thresholds);
                } else {
                    breakers = breakers.forCluster(name, thresholds);
                }
            }
        }
        if (breakers != circuitBreakers) withCircuitBreakers(breakers);
    }

    @Override
    public HttpProxyServerBootstrap withRetryPolicy(RetryPolicy retryPolicy) {
        this.retryPolicy = retryPolicy;
        return this;
    }

    @Override
    public RetryPolicy getRetryPolicy() {
        return retryPolicy;
    }

    @Override
    public HttpProxyServerBootstrap withOutlierDetection(OutlierDetection outlierDetection) {
        this.outlierDetection = outlierDetection;
        return this;
    }

    /** The proxies that {@code setting} lists for the health check. */
    public static List<ChainedProxy> healthChecked(String setting, String urls) {
        return ProxyUtils.chainedProxyUrls(setting, urls).stream().map(UpstreamProxyManager::proxy).toList();
    }

    @Override
    public HttpProxyServerBootstrap withChainedProxyHealthCheck(org.microproxy.ChainedProxyHealthCheck check,
            List<ChainedProxy> proxies) {
        this.chainedProxyHealthCheck = check;
        this.healthCheckedProxies = List.copyOf(proxies);
        return this;
    }

    @Override
    public OutlierDetection getOutlierDetection() {
        return outlierDetection;
    }

    /**
     * {@code --outlier-detection} and the {@code outlier_detection} property: {@code off} (or
     * {@code none}) for none, otherwise settings as {@link OutlierDetection#parse} reads them.
     */
    private static OutlierDetection parseOutlierDetection(String spec) {
        String s = spec.strip();
        return s.equalsIgnoreCase("off") || s.equalsIgnoreCase("none") ? null : OutlierDetection.parse(s);
    }

    /**
     * {@code retry_on} (Envoy's condition names, separated by commas), {@code num_retries}, {@code
     * per_try_timeout} (milliseconds), {@code retriable_status_codes}, {@code retry_backoff}
     * ({@code <base>,<max>} milliseconds), {@code retry_non_idempotent} and {@code
     * retry_max_replay_bytes}, each changing the policy set so far ({@link RetryPolicy#parseRetryOn},
     * {@link RetryPolicy#parseStatusCodes}, {@link RetryPolicy#parseBackoff}), and {@code
     * retry_budget} ({@link RetryPolicy.Budget#parse}, or {@code off}).
     */
    private void applyRetryPolicyProperties(Properties p) {
        String[] keys = {"retry_on", "num_retries", "per_try_timeout", "retriable_status_codes", "retry_backoff",
                "retry_non_idempotent", "retry_max_replay_bytes", "retry_budget"};
        boolean any = false;
        for (String key : keys) any |= p.containsKey(key);
        if (!any) return;
        RetryPolicy.Builder b = retryPolicy == null ? RetryPolicy.builder() : retryPolicy.toBuilder();
        if (p.containsKey("retry_on")) b.retryOn(RetryPolicy.parseRetryOn(p.getProperty("retry_on")));
        if (p.containsKey("num_retries")) b.numRetries(Integer.parseInt(p.getProperty("num_retries").strip()));
        if (p.containsKey("per_try_timeout")) {
            b.perTryTimeout(Duration.ofMillis(Long.parseLong(p.getProperty("per_try_timeout").strip())));
        }
        if (p.containsKey("retriable_status_codes")) {
            b.retriableStatusCodes(RetryPolicy.parseStatusCodes(p.getProperty("retriable_status_codes")));
        }
        if (p.containsKey("retry_backoff")) b.backoff(RetryPolicy.parseBackoff(p.getProperty("retry_backoff")));
        if (p.containsKey("retry_non_idempotent")) {
            b.retryNonIdempotent(Boolean.parseBoolean(p.getProperty("retry_non_idempotent").strip()));
        }
        if (p.containsKey("retry_max_replay_bytes")) {
            b.maxReplayBytes(Integer.parseInt(p.getProperty("retry_max_replay_bytes").strip()));
        }
        if (p.containsKey("retry_budget")) {
            String budget = p.getProperty("retry_budget").strip();
            b.budget(budget.equalsIgnoreCase("off") || budget.equalsIgnoreCase("none") ? null
                    : RetryPolicy.Budget.parse(budget));
        }
        withRetryPolicy(b.build());
    }

    /**
     * The {@code host:port} a property key names after {@code prefix}: {@code host_port} (the
     * port after the last underscore, since a key cannot hold a plain colon), or {@code host:port}
     * written with escaped colons ({@code \:}).
     */
    static String propertyHostAndPort(String key, String prefix) {
        String rest = key.substring(prefix.length());
        if (rest.matches(".*:[0-9]+")) return rest;
        int underscore = rest.lastIndexOf('_');
        if (underscore <= 0) throw new IllegalArgumentException(key + " must end with <host>_<port>");
        return rest.substring(0, underscore) + ":" + rest.substring(underscore + 1);
    }

    @Override
    public HttpProxyServerBootstrap withPoolIdleTimeout(Duration idleTimeout) {
        this.poolIdleTimeout = Durations.capped(idleTimeout);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withUpstreamMaxRequestsPerConnection(int max) {
        if (max < 0) throw new IllegalArgumentException("upstream max requests per connection must not be negative: " + max);
        this.upstreamMaxRequestsPerConnection = max;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withUpstreamMaxConnectionDuration(Duration duration) {
        this.upstreamMaxConnectionDuration = nonNegative(duration, "upstream max connection duration");
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withUpstreamDrainTimeout(Duration timeout) {
        this.upstreamDrainTimeout = nonNegative(timeout, "upstream drain timeout");
        return this;
    }

    private static Duration nonNegative(Duration d, String what) {
        Objects.requireNonNull(d, what);
        if (d.isNegative()) throw new IllegalArgumentException(what + " must not be negative: " + d);
        return Durations.capped(d);
    }

    @Override
    public HttpProxyServerBootstrap withPoolSharedMitmConnections(boolean poolSharedMitmConnections) {
        this.poolSharedMitmConnections = poolSharedMitmConnections;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withPoolPerRequestInMitm(boolean poolPerRequestInMitm) {
        this.poolPerRequestInMitm = poolPerRequestInMitm;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withUseDnsSec(boolean useDnsSec) {
        this.serverResolver = useDnsSec ? new DnssecHostResolver() : new DefaultHostResolver();
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withReloadMaxLoginChecks(int max) {
        if (max < 1 || max > 1000) {
            throw new IllegalArgumentException("the most login checks at a time of a reload must be 1 to 1000: " + max);
        }
        this.reloadMaxLoginChecks = max;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withReloadLoginTimeout(Duration timeout) {
        Objects.requireNonNull(timeout, "timeout");
        if (timeout.compareTo(Duration.ofMillis(1)) < 0 || timeout.compareTo(Duration.ofHours(1)) > 0) {
            throw new IllegalArgumentException("the login timeout of a reload must be 1 millisecond to 1 hour: " + timeout);
        }
        this.reloadLoginTimeout = timeout;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withDrainTime(Duration drainTime) {
        if (Objects.requireNonNull(drainTime, "drainTime").isNegative()) {
            throw new IllegalArgumentException("the drain time must not be negative: " + drainTime);
        }
        this.drainTime = Durations.capped(drainTime);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withDrainStrategy(DrainStrategy strategy) {
        this.drainStrategy = Objects.requireNonNull(strategy, "strategy");
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withHealthCheckPath(String path, boolean passThrough) {
        if (path != null && !path.startsWith("/")) {
            throw new IllegalArgumentException("a health-check path starts with /: " + path);
        }
        this.healthCheckPath = path;
        this.healthCheckPassThrough = passThrough;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAdmin(InetSocketAddress address) {
        this.adminAddress = address;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAdminToken(String token) {
        if (token != null && token.isEmpty()) throw new IllegalArgumentException("the admin token is empty");
        this.adminToken = token;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withAdminInsecure(boolean insecure) {
        this.adminInsecure = insecure;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withStatsListener(InetSocketAddress address) {
        this.statsAddress = address;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withStatsListenerPaths(Map<String, String> paths) {
        Map<String, String> copy = new java.util.LinkedHashMap<>();
        paths.forEach((path, target) -> {
            if (path == null || !path.startsWith("/")) {
                throw new IllegalArgumentException("a stats listener path must start with /: " + path);
            }
            if (AdminServer.STATS_PATHS.contains(path) || path.equals("/")) {
                throw new IllegalArgumentException(path + " is already one of the stats listener's own paths");
            }
            if (!AdminServer.STATS_PATHS.contains(target)) {
                throw new IllegalArgumentException(path + " answers as " + target + ", which is not one of "
                        + AdminServer.STATS_PATHS);
            }
            copy.put(path, target);
        });
        this.statsPaths = java.util.Collections.unmodifiableMap(copy);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withReadinessCheck(java.util.function.BooleanSupplier check) {
        this.readinessCheck = check;
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withOverloadManager(org.microproxy.OverloadManager manager) {
        this.overloadManager = manager;
        return this;
    }

    @Override
    public org.microproxy.OverloadManager getOverloadManager() {
        return overloadManager;
    }

    @Override
    public HttpProxyServerBootstrap withCommandLineOptions(List<String> options) {
        this.commandLineOptions = List.copyOf(options);
        return this;
    }

    @Override
    public HttpProxyServerBootstrap withGroups(org.microproxy.Groups groups, org.microproxy.GroupDirection direction) {
        Objects.requireNonNull(groups, "groups");
        Objects.requireNonNull(direction, "direction");
        if (fileWithoutGroups) {
            throw new IllegalStateException("these settings are from a file without groups, whose keys may not go with them: put"
                    + " groups and groups_direction into the file, or make all settings in Java");
        }
        this.groups = groups;
        this.groupDirection = direction;
        return this;
    }

    @Override
    public HttpProxyServer start() {
        DefaultHttpProxyServerBootstrap config = copy();
        config.agentDefaults();
        return new DefaultHttpProxyServer(config).start();
    }

    private static int positive(int v) {
        if (v <= 0) throw new IllegalArgumentException("must be positive: " + v);
        return v;
    }
}

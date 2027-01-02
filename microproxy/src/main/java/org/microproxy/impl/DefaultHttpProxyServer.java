package org.microproxy.impl;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.System.Logger.Level;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Deque;
import java.util.Map;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import java.util.function.Supplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509TrustManager;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyManager;
import org.microproxy.DrainStrategy;
import org.microproxy.FailureResponder;
import org.microproxy.FlowTracer;
import org.microproxy.HostResolver;
import org.microproxy.Http2Options;
import org.microproxy.AgentOptions;
import org.microproxy.Http3Options;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.KeyMaterial;
import org.microproxy.MitmManager;
import org.microproxy.PoolMetrics;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.ProxyProtocolMode;
import org.microproxy.RelayOptions;
import org.microproxy.RetryBackoff;
import org.microproxy.ReverseProxyMode;
import org.microproxy.ServerState;
import org.microproxy.SslContextSource;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.frames.FrameInterceptor;
import org.microproxy.quic.QuicFraming;
import org.microproxy.quic.QuicInterceptor;
import org.microproxy.tcp.TcpInterceptor;
import org.microproxy.udp.UdpInterceptor;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.CertificateFiles;
import org.microproxy.tls.SslContexts;
import org.microproxy.extras.StickyCookie;

/**
 * The proxy server. A platform thread accepts connections and hands each to its own virtual
 * thread, which serves the connection with plain blocking I/O.
 */
public final class DefaultHttpProxyServer implements HttpProxyServer {

    private static final System.Logger LOG = System.getLogger(DefaultHttpProxyServer.class.getName());

    final DefaultHttpProxyServerBootstrap config;
    final String name;
    final boolean transparent;
    /** The port transparent TLS connections go to, on the host their SNI names. */
    final int transparentTlsPort;
    /** Which TLS connections are intercepted by host name; null when every one may be. */
    final HostRules hostRules;
    /** Hosts relayed as raw TCP even when they look like HTTP; null when there are none. */
    final TcpHosts tcpHosts;
    /** Hosts whose intercepted QUIC is relayed stream by stream whatever its ALPN; null when there are none. */
    final TcpHosts quicHosts;
    /**
     * The fixed upstream in reverse proxy mode; null for a forward proxy. A relay's is {@link
     * #RELAY_ORIGIN}: it serves its users as a reverse proxy does. One with {@link #routes} has
     * {@link #ROUTES_ORIGIN}.
     */
    final ReverseProxyMode reverseProxy;
    final boolean keepHostHeader;
    /**
     * A relay's {@link #reverseProxy}, which no connection is ever made to: a relay's user requests
     * go down its agents' tunnels ({@link #tunnels}), but every check of reverse mode applies to
     * them (origin-form requests, no {@code CONNECT}, no MITM, no CONNECT-UDP, HTTP/3 as an origin).
     * The {@code .invalid} name (RFC 6761) resolves nowhere.
     */
    static final ReverseProxyMode RELAY_ORIGIN = new ReverseProxyMode("http", "relay.invalid", 80);
    /**
     * The {@link #reverseProxy} of a proxy with {@link #routes}, which no connection is ever made
     * to: its requests go to the endpoints of the routes' clusters, but every check of reverse mode
     * applies to them, as to a relay's.
     */
    static final ReverseProxyMode ROUTES_ORIGIN = new ReverseProxyMode("http", "routes.invalid", 80);
    /** The lookups of the strict DNS clusters among {@link #routes}; null for none. */
    final ClusterDns clusterDns;
    /** The active health checks of the clusters among {@link #routes} that have one; null for none. */
    final ClusterHealth clusterHealth;
    /** The active health checks of the chained proxies; null for none. */
    final ChainedProxyHealth chainedProxyHealth;
    /** The name lookups of the health checks: the clusters' and the agent's. */
    final HealthLookups healthLookups = new HealthLookups();
    /** The relay's options ({@code withRelay}); null when the proxy is no relay. */
    final RelayOptions relay;
    /** The agent's options ({@code withAgent}); null when the proxy is no agent. */
    final AgentOptions agent;
    /** Picks the backend of a relay's user requests ({@link RelayOptions#routes()}); null when the proxy is no relay. */
    final TunnelRouter tunnelRouter;
    /** Whether the listener serves SOCKS clients only / SOCKS clients besides HTTP ones. */
    final boolean socksServer;
    final boolean socksDetection;
    final SslContextSource sslContextSource;
    final boolean authenticateSslClients;
    final MitmManager mitmManager;
    final FailureResponder failureResponder;
    /** Socket read/write buffers, lent to connections only while bytes are moving. */
    final BufferPool ioBuffers = new BufferPool(16384, 512);
    /**
     * What is read from servers besides bodies: heads, and the framing of chunks. What comes of a body with a head waits
     * there for as long as the client reads nothing, so they are small.
     */
    final BufferPool headBuffers = new BufferPool(4096, 512);
    /** Buffers for relaying bodies no filter inspects, lent per body. */
    final RelayBuffers relayBuffers = new RelayBuffers();
    /**
     * Resolves server names for every connection to a server: the configured resolver, behind
     * the {@link #destinations} guard, so that what it answers is judged each time it is asked.
     */
    final HostResolver serverResolver;
    /** Connects to the addresses {@link #resolve} finds. */
    final HappyEyeballs happyEyeballs;
    /** Runs the lookups of {@link #serverResolver}, each for a limited time and so many at once. */
    final TimedLookups lookups;
    /** Enforces the destination policy ({@link org.microproxy.DestinationPolicy}) where connections are opened. */
    final DestinationGuard destinations;
    /** Counts and logs the requests that name another host than their connection reaches. */
    final HostConsistency hosts;
    /** The one log of policy decisions, and which credential's binding the request a thread serves is under. */
    final DecisionLog decisions;
    final InetSocketAddress localAddress;
    final boolean allowRequestsToOriginServer;
    /** Whether clients' own {@code https://} requests are fetched over TLS, or refused. */
    final boolean tlsOrigination;
    final String proxyAlias;
    /** How request bodies are decompressed; null when they are not. */
    final org.microproxy.RequestDecompression requestDecompression;
    /** Whether client connections start with a PROXY header: always, maybe, or never. */
    final ProxyProtocolMode proxyProtocolMode;
    /** Whether {@link #proxyProtocolMode} is not {@link ProxyProtocolMode#OFF}. */
    final boolean acceptProxyProtocol;
    /** The peers whose PROXY headers are honored. */
    final ProxyProtocol.TrustedSources proxyProtocolTrustedSources;
    final boolean sendProxyProtocol;
    /** Whether an HTTP/1.x client that ended its output still gets its answer, however long it takes. */
    final boolean halfClosedClients;
    final int maxWebSocketFrameBufferSize;
    final int maxWebSocketMessageSize;
    /** Shared server connection pool, or null when connections are kept per client. */
    final SharedConnectionPool pool;
    /** When connections to servers and chained proxies are retired (their requests, their age). */
    final UpstreamConnectionLimits upstreamLimits;
    final boolean poolSharedMitmConnections;
    final boolean poolPerRequestInMitm;
    /** Envoy's circuit breakers: what each upstream has in use, against its thresholds. */
    final UpstreamCircuitBreakers circuitBreakers;
    /** Envoy's outlier detection ({@link org.microproxy.HttpProxyServerBootstrap#withOutlierDetection}); null for none. */
    final OutlierDetector outlierDetector;
    /** Numbers the MITM managers chosen per connection, for pool keys; weak, so they can be collected. */
    private final Map<MitmManager, Long> mitmManagerIds = new WeakHashMap<>();
    private final ReentrantLock mitmManagerIdsLock = new ReentrantLock();
    private long nextMitmManagerId;
    final Trackers trackers = new Trackers();
    /** Traces exchanges and flows; {@link FlowTracer#NOOP} when tracing is off. */
    final FlowTracer tracer;
    /** The proxy's own metrics, resolved once; no-ops without metrics. */
    final ProxyStats stats;
    final RateLimiter readLimiter;
    final RateLimiter writeLimiter;

    private volatile Duration idleConnectionTimeout;
    private volatile int connectTimeoutMs;
    final SocketBuffers socketBuffers;
    /** What keeps the sockets within the memory limit; null if there is none, or if that was not asked for. */
    private final SocketMemory.Fit fit;
    final Duration tlsHandshakeTimeout;
    /** Backoff between chained proxy attempts; {@link RetryBackoff#none()} when off. */
    final RetryBackoff chainedProxyBackoff;
    /** The TLS versions every TLS socket starts with, before configuration hooks; null for the contexts' defaults. */
    final String[] tlsProtocols;
    /** Whether HTTP/3 alternatives are removed from Alt-Svc response headers, for clients of the explicit proxy. */
    final boolean stripAltSvcH3;
    /** Whether they are removed for clients whose traffic was redirected to the proxy. */
    final boolean stripAltSvcH3Transparent;
    /** The UDP port of the transparent QUIC listener (0 for any), or -1 for none. */
    final int transparentQuicPort;
    /** The certificate the transparent QUIC listener presents for a server name; null when it intercepts nothing. */
    private final Function<String, KeyMaterial> transparentQuicKeys;
    /** The transparent QUIC listener, once started; null without one. */
    private volatile TransparentQuicListener transparentQuicListener;
    /** Whether intercepted TLS offers HTTP/2 (ALPN {@code h2}); the codec is known to be present. */
    final boolean http2;
    /** Whether TLS connections to servers offer HTTP/2; the codec is known to be present. */
    final boolean http2Upstream;
    /** Whether the plain listener serves HTTP/2 with prior knowledge; the codec is known to be present. */
    final boolean http2Cleartext;
    /** Whether it serves nothing else: other connections are a connection error (see {@link #http2Cleartext}). */
    final boolean http2CleartextOnly;
    final Http2Options http2Options;
    /** Sees every HTTP/2 frame (see {@link FrameInterceptor}); null for none, which costs nothing. */
    final FrameInterceptor frameInterceptor;
    /** What becomes of traffic whose hook failed. */
    final HookFailures hookFailures;
    /** What hooks and filters that are only told of something threw, for the log. */
    final FailureLog watcherFailures = new FailureLog();
    /** Sees the bytes of raw tunnels (see {@link TcpInterceptor}); null for none, which costs nothing. */
    final TcpInterceptor tcpInterceptor;
    /** The UDP hooks of CONNECT-UDP flows, or null. */
    final UdpInterceptor udpInterceptor;
    /** The hooks of QUIC intercepted stream by stream (see {@link QuicInterceptor}), or null. */
    final QuicInterceptor quicInterceptor;
    /** Which streams of QUIC intercepted stream by stream the interceptor sees as messages. */
    final QuicFraming quicFraming;
    /** Decides on the QUIC inside CONNECT-UDP flows; null unless {@link Http3Options#connectUdpInterceptQuic()}. */
    private volatile MasqueQuic masqueQuic;
    /**
     * The template CONNECT-UDP requests name their targets with; null unless a forward proxy serves
     * CONNECT-UDP (with HTTP/3, or {@code withConnectUdp}).
     */
    final ConnectUdpTemplate connectUdpTemplate;
    /** The CONNECT-UDP flows open now, against {@link Http3Options#connectUdpMaxFlows()}. */
    final UdpFlowBound udpFlows = new UdpFlowBound();
    /** The HTTP/2 connections to servers; null without {@link #http2Upstream}. */
    final Http2Origins http2Origins;
    /**
     * The HTTP/2 connections to chained proxies ({@link org.microproxy.ChainedProxy#http2()}); null
     * without the http2-codec module, which leaves such proxies to HTTP/1.1.
     */
    final Http2Origins http2Proxies;
    /** Whether the reverse proxy serves HTTP/3 on UDP; the modules are known to be present. */
    final boolean http3;
    final Http3Options http3Options;
    /** The certificate the HTTP/3 listener presents for a server name; null without {@link #http3}. */
    private final Function<String, KeyMaterial> http3Keys;
    /** What the HTTP/3 listener verifies the certificates it requires of clients with; null when it requires none. */
    final X509TrustManager http3ClientTrust;
    /** The HTTP/3 listener, once started; null without {@link #http3}. */
    private volatile Http3Listener http3Listener;
    /** The Alt-Svc value that advertises the HTTP/3 listener on TCP responses; null for none. */
    volatile String http3AltSvc;
    /** The QUIC connections to HTTP/3 servers; null without HTTP/3 upstream. */
    final Http3Origins http3Origins;
    /**
     * The key that seals the session tickets of the proxy's QUIC listeners (a quic {@code
     * Ticketer}, typed so that the class loads without the module), made on first use.
     */
    volatile Object quicTicketer;
    /**
     * The anti-replay record of the proxy's QUIC servers (a quic {@code EarlyDataPolicy}), which
     * all of them share as they share the ticket key, so that a ticket's early data is accepted
     * once in all; made on first use.
     */
    volatile Object quicEarlyDataPolicy;
    /** The writer of the QUIC connections' qlog files (a {@link QlogWriter}), made on first use; null before, or without qlog. */
    volatile Object qlogWriter;
    /** Draws the backoff jitter; null for a {@link ThreadLocalRandom}. Replaceable by tests. */
    volatile java.util.random.RandomGenerator backoffRandom;
    /**
     * Waits out a backoff of the given nanoseconds instead of the real wait, which watches the
     * client; null for the real wait. Replaceable by tests, so they need not sleep.
     */
    volatile java.util.function.LongConsumer backoffSleeper;

    final Set<ClientConnection> connections = ConcurrentHashMap.newKeySet();
    /**
     * The limits on client connections held at once, which the listeners' connections are admitted
     * by; one for a server and its clones, as Envoy's limit counts all of a process's listeners.
     */
    final DownstreamConnectionLimits downstreamLimits;
    /** See {@link #live()}. */
    private volatile LiveSettings live;
    /** The budget of the bodies held whole. */
    final HeldBytes heldBytes;
    /** The limits on a relay's ports for agents, whose places are not the clients'. */
    final DownstreamConnectionLimits agentLimits;
    private final long requestHeadBytes;
    /** What the limits make of the addresses of this server's clients, whoever shares the counts. */
    private final DownstreamConnectionLimits.Listener addresses;
    /** The same of agents. */
    private final DownstreamConnectionLimits.Listener agentAddresses;
    private final LimitLog limitLog;
    /** The overload manager's monitors and actions' scales; one with none when not configured. */
    final Overload overload;
    private ServerSocket serverSocket;
    ExecutorService executor;
    /** The timers of client connections' lifetime limits; made as the server binds. */
    volatile ConnectionLifetimes lifetimes;
    /** The exchanges' max_stream_duration timers (ExchangeDeadlines); made when the server starts. */
    ExchangeDeadlines exchangeDeadlines;
    private volatile Thread acceptor;
    private final AcceptLoop<Socket> accepts;
    /** What its certificate source and MITM manager said as it was made, for its security warnings. */
    volatile SecurityWarnings.Seen seen;
    /** Whether the warning for an explicit EAGER server handshake with a browser profile was logged. */
    final AtomicBoolean warnedEagerBrowserProfile = new AtomicBoolean();
    private final AtomicBoolean stopping = new AtomicBoolean();
    private InetSocketAddress boundAddress;

    /** How long stopping lets exchanges finish, and how long a drain the admin starts lasts. */
    final Duration drainTime;
    final DrainStrategy drainStrategy;
    /** The path health checks are answered on; null for none. */
    final String healthCheckPath;
    final boolean healthCheckPassThrough;
    private final AtomicReference<ServerState> state = new AtomicReference<>(ServerState.PRE_INITIALIZING);
    private volatile boolean healthCheckFailed;
    /** Set once the listeners stop accepting: a drain's end, {@link #stopListeners}, or stopping. */
    private final AtomicBoolean listenersStopped = new AtomicBoolean();
    /** Set by the first {@link #drain}; later ones wait for it. */
    private final AtomicBoolean drainBegun = new AtomicBoolean();
    private final CountDownLatch drainDone = new CountDownLatch(1);
    /** Counted down when stopping begins, which ends a drain in progress early. */
    private final CountDownLatch stopBegun = new CountDownLatch(1);
    /** Whether a drain has started; then when ({@link System#nanoTime}), for how long, and whether all at once. */
    private volatile boolean drainStarted;
    private volatile long drainStartNanos;
    private volatile long drainNanos;
    private volatile boolean drainImmediate;
    /** The admin listener, while it runs; null without one. */
    private volatile AdminServer admin;
    /** Whose the client connections are, by server name or by login; null where no connection is a group's. */
    final GroupConnections groupConnections;
    /** Whether the clients of groups log in, and say by that whose they are. */
    final boolean groupsLogIn;
    /** The read-only stats listener, while it runs; null without one. */
    private volatile AdminServer statsListener;
    /** The relay's or agent's reverse tunnels; null when the proxy is neither. */
    final TunnelService tunnel;
    /**
     * The relay's tunnels, which its user requests take ({@link TunnelRegistry#stream}); null when
     * the proxy is no relay (or a test gave it a tunnel service of its own).
     */
    final TunnelRegistry tunnels;
    /** Held for each call to {@link #tunnel}, which is never called concurrently. */
    private final ReentrantLock tunnelLock = new ReentrantLock();
    /** When the proxy started ({@link System#nanoTime}), for its uptime. */
    final long startNanos = System.nanoTime();

    DefaultHttpProxyServer(DefaultHttpProxyServerBootstrap b) {
        GroupRules.check(b);
        if (!Http2Support.available()) {
            if (Boolean.TRUE.equals(b.http2) || Boolean.TRUE.equals(b.http2Upstream) || b.http2Cleartext
                    || b.http2CleartextOnly) {
                // Asked for explicitly: fail at startup, not on the first client that asks for h2.
                throw new IllegalStateException(Http2Support.MISSING);
            }
            // On by default: HTTP/1.1 it is, said once.
            if (b.http2 == null || b.http2Upstream == null) Http2Support.defaultsFallBack();
        }
        if (b.reverseProxy != null && b.reverseProxy.h2c() && !b.offersHttp2Upstream()) {
            // HTTP/2 with prior knowledge or nothing: never HTTP/1.1 to an h2c:// upstream. An agent's
            // target is its reverse proxy upstream (agentDefaults), but is set as the agent's.
            String upstream = b.agent != null
                    ? "an agent's h2c:// target (AgentOptions.Builder.target, --tunnel-to, tunnel_to)"
                    : "an h2c:// reverse proxy upstream";
            throw new IllegalStateException(Http2Support.available()
                    ? upstream + " is spoken to in HTTP/2 only, so HTTP/2 to servers"
                            + " (withHttp2Upstream, --http2-upstream, http2_upstream) cannot be off"
                    : upstream + " needs the http2-codec module (io.github.mahmoudimus:http2-codec)"
                            + " on the class path; add its jar to the class path or use the microproxy-starlark -all"
                            + " jar, which bundles it");
        }
        if ((b.http3 || b.http3Upstream || b.transparentQuicPort >= 0) && !Http3Support.available()) {
            throw new IllegalStateException(Http3Support.MISSING);
        }
        if (b.http2CleartextOnly && (b.sslContextSource != null || b.socksServer || b.socksDetection || b.transparent
                || b.reverseProxy != null && b.reverseProxy.rawTcp())) {
            throw new IllegalStateException("an h2c-only listener (withHttp2CleartextOnly, --http2-cleartext-only,"
                    + " http2_cleartext_only) serves HTTP/2 with prior knowledge alone, so not with a TLS listener, SOCKS,"
                    + " transparent mode or a tcp:// reverse proxy");
        }
        checkTogether(b);
        if (b.connectUdp && (b.reverseProxy != null || b.reverseRoutes != null)) {
            throw new IllegalStateException("CONNECT-UDP (withConnectUdp, --masque, masque) is served by a forward proxy,"
                    + " not a reverse proxy" + (b.reverseRoutes == null ? "" : " with routes (withReverseRoutes, "
                            + RouteSettings.ROUTE_NAMES + ")"));
        }
        if (b.connectUdp && !Http3Support.available()) {
            throw new IllegalStateException("CONNECT-UDP is enabled (withConnectUdp, --masque, masque) but the quic and"
                    + " http3-codec modules (io.github.mahmoudimus:quic, io.github.mahmoudimus:http3-codec) are not both"
                    + " on the class path; add their jars to the class path or use the microproxy-starlark -all jar,"
                    + " which bundles them");
        }
        if (b.transparentQuicPort >= 0 && (!b.transparent || b.reverseProxy != null || b.reverseRoutes != null)) {
            throw new IllegalStateException("transparent QUIC (withTransparentQuicPort, --transparent-quic-port,"
                    + " transparent_quic_port) needs transparent mode (withTransparent, --transparent), and no reverse proxy"
                    + (b.reverseRoutes == null ? "" : " routes (withReverseRoutes, " + RouteSettings.ROUTE_NAMES + ")"));
        }
        if (b.transparentQuicPort >= 0 && b.requiresClientCertificates()) {
            throw new IllegalStateException("the listener requires client certificates (withAuthenticateSslClients), which"
                    + " the clients of transparent QUIC (withTransparentQuicPort, --transparent-quic-port,"
                    + " transparent_quic_port) cannot be asked for: they would be served without one");
        }
        if ((b.http3 || b.transparentQuicPort >= 0) && b.proxyProtocolMode == ProxyProtocolMode.REQUIRED) {
            // (A client that goes round the load balancer is refused over TCP: it has no header.)
            if (!b.http3Options.quicWithoutProxyProtocol()) {
                throw new IllegalStateException("every TCP connection must start with a PROXY header"
                        + " (withAcceptProxyProtocol, --accept-proxy-protocol, allow_proxy_protocol), which QUIC has none of:"
                        + " over HTTP/3 (withHttp3, --http3, http3) or transparent QUIC (withTransparentQuicPort,"
                        + " --transparent-quic-port, transparent_quic_port), clients that go round the load balancer would"
                        + " be served. Turn QUIC off, or say that they may be (Http3Options.quicWithoutProxyProtocol,"
                        + " --quic-without-proxy-protocol, quic_without_proxy_protocol)");
            }
        }
        if (b.http3 && b.reverseProxy != null && b.reverseProxy.rawTcp()) {
            throw new IllegalStateException("HTTP/3 (withHttp3, --http3, http3) is served by a reverse proxy only for an"
                    + " http:// or https:// upstream (--mode reverse:https://host), not a tcp:// one");
        }
        if (b.http3 && b.reverseProxy == null && b.reverseRoutes == null && b.relay == null && !b.servesInboundGroups()
                && (b.sslContextSource == null || b.transparent)) {
            // A forward proxy serves HTTP/3 next to its own TLS listener, to clients that know the
            // proxy speaks it (MASQUE clients): browsers never send HTTP/3 to a proxy otherwise.
            throw new IllegalStateException("HTTP/3 (withHttp3, --http3, http3) is served by a forward proxy only next"
                    + " to its TLS listener (withSslContextSource, --listener-keystore), and not in transparent mode,"
                    + " whose clients' QUIC goes to --transparent-quic-port");
        }
        this.seen = SecurityWarnings.Seen.of(b, checkClientCertificates(b));
        this.http3Keys = b.http3 ? http3Keys(b, () -> upstreamHost(live().config)) : null;
        this.http3ClientTrust = b.http3 && b.requiresClientCertificates()
                ? http3ClientTrust(b.sslContextSource) : null;
        this.config = b;
        this.name = b.name;
        this.accepts = new AcceptLoop<>(name + " listener", () -> !refusesNewConnections(), this::acceptFailed);
        // The admin listener shows the stats: it turns them on.
        if ((b.adminAddress != null || b.statsAddress != null) && !b.stats.enabled()) {
            b.stats = org.microproxy.stats.StatsRegistry.create();
        }
        this.outlierDetector = b.outlierDetection == null ? null
                : new OutlierDetector(b.outlierDetection, this::clusterName, this::outlierStats);
        this.stats = new ProxyStats(b.stats, b.name, outlierDetector, b.groups != null);
        if (b.reverseRoutes != null) {
            // (Its clusters' stats from the start, before any server's takes the room they need.)
            for (org.microproxy.UpstreamCluster c : b.reverseRoutes.clusters()) stats.routes(c.name());
        }
        this.transparent = b.transparent;
        this.transparentTlsPort = b.transparentTlsPort;
        this.hostRules = HostRules.of(b.ignoreHosts, b.allowHosts);
        this.tcpHosts = TcpHosts.of(b.tcpHosts);
        this.quicHosts = TcpHosts.of(b.quicHosts);
        this.relay = b.relay;
        this.agent = b.agent;
        this.tunnelRouter = b.relay != null ? new TunnelRouter(b.relay) : null;
        // A relay serves its users as an origin: as a reverse proxy, which keeps their Host for
        // the agent (the tunnel's server is no host of its own to name).
        this.reverseProxy = b.relay != null ? RELAY_ORIGIN
                : b.reverseRoutes != null || b.servesInboundGroups() ? ROUTES_ORIGIN : b.reverseProxy;
        this.groupConnections = b.groups != null ? new GroupConnections(this::live) : null;
        this.groupsLogIn = b.groups != null && !b.servesInboundGroups();
        this.live = new LiveSettings(b, new MirrorTargets(), jwtOf(b, null));
        measureKeys(live);
        RouteTable routes = live.routes;
        this.keepHostHeader = b.keepHostHeader || b.relay != null;
        if ((b.socksServer || b.socksDetection)
                && (b.reverseProxy != null || b.reverseRoutes != null || b.sslContextSource != null)) {
            throw new IllegalStateException("SOCKS clients are served neither by a reverse proxy"
                    + (b.reverseRoutes == null ? "" : " (withReverseRoutes, " + RouteSettings.ROUTE_NAMES + ")")
                    + " nor on a TLS listener");
        }
        this.socksServer = b.socksServer;
        this.socksDetection = b.socksDetection;
        this.sslContextSource = b.sslContextSource;
        this.authenticateSslClients = b.requiresClientCertificates();
        // A relay intercepts nothing: its CONNECTs go down the tunnels (checkTunnels warns of a MITM manager set).
        this.mitmManager = b.relay != null ? null : b.mitmManager;
        stats.checkStatsSources(live.filtersSource);
        this.failureResponder = b.failureResponder;
        this.decisions = new DecisionLog();
        this.destinations = new DestinationGuard(b.destinationPolicy, stats.destination, decisions);
        this.hosts = new HostConsistency(stats.host, decisions);
        // A credential's binding and counters: asked of the authenticator each time, since it may change what it is configured with.
        decisions.bindings((by, name) -> {
            ProxyAuthenticator a = by.proxyAuthenticator;
            return a == null ? null : a.credentials().get(name);
        });
        decisions.credentialRefused((by, name) -> {
            ProxyAuthenticator a = by.proxyAuthenticator;
            if (a != null) stats.credentials.of(name, a.credentials()).denied.inc();
        });
        if (b.proxyAuthenticator != null) stats.credentials.prime(b.proxyAuthenticator.credentials().keySet());
        this.lookups = new TimedLookups(b.serverResolver, decisions::client, destinations::ofConfiguration);
        this.serverResolver = destinations.around(lookups);
        this.happyEyeballs = new HappyEyeballs(b.happyEyeballs ? b.happyEyeballsDelay.toMillis() : 0);
        destinations.follow(this::live);
        destinations.listensOn(this::ownTcpAddresses, this::ownUdpAddresses);
        // The destinations the operator configured need no allowance (the exact host:port).
        if (b.reverseProxy != null) destinations.operatorConfigured(b.reverseProxy.host(), b.reverseProxy.port());
        if (b.reverseRoutes != null) {
            destinations.warnOfServers(b.reverseRoutes); // (its servers: LiveSettings.servers)
        }
        this.clusterDns = routes == null ? null : ClusterDns.ofAny(routes.balancers(),
                b.clusterLookup != null ? b.clusterLookup : ClusterDns.lookupOf(b.serverResolver),
                this::admitsMember, this::leftClusters);
        this.clusterHealth = routes == null ? null : ClusterHealth.ofAny(routes.balancers(), this::checkMember, hostAndPort -> {
                    if (outlierDetector != null) outlierDetector.uneject(hostAndPort);
                });
        if (clusterDns != null && clusterHealth != null) clusterDns.onChange(clusterHealth::joined);
        this.chainedProxyHealth = b.chainedProxyHealthCheck == null ? null : chainedProxyHealth(b.chainedProxyHealthCheck, b);
        if (b.agent != null && b.agent.target() != null) {
            destinations.operatorConfigured(b.agent.target().host(), b.agent.target().port());
        }
        if (b.agent != null) {
            // The TCP ports the relay may open through the agent, on its TCP host (else its target's).
            ReverseProxyMode tcpTarget = b.agent.target() != null ? b.agent.target() : b.reverseProxy;
            String tcpHost = b.agent.tcpHost() != null ? b.agent.tcpHost() : tcpTarget == null ? null : tcpTarget.host();
            if (tcpHost != null) {
                for (int port : b.agent.tcpPorts()) destinations.operatorConfigured(tcpHost, port);
            }
        }
        if (b.requestMirror != null) {
            // The mirror's own target is the operator's; one a filter or script chooses per request is judged.
            try {
                HostAndPort mirror = HostAndPort.parse(b.requestMirror.target(), 80);
                destinations.operatorConfigured(mirror.host(), mirror.port());
                this.mirrorTarget = mirror;
            } catch (IllegalArgumentException e) {
                // not a host and port: nothing is implied
            }
        }
        this.localAddress = b.localAddress;
        this.allowRequestsToOriginServer = b.allowRequestToOriginServer;
        this.tlsOrigination = b.tlsOrigination;
        this.proxyAlias = Objects.requireNonNullElseGet(b.proxyAlias, ProxyUtils::newPseudonym);
        this.requestDecompression = b.requestDecompression;
        this.proxyProtocolMode = b.proxyProtocolMode;
        this.acceptProxyProtocol = b.proxyProtocolMode != ProxyProtocolMode.OFF;
        this.proxyProtocolTrustedSources = b.proxyProtocolTrustedSources;
        this.sendProxyProtocol = b.sendProxyProtocol;
        this.halfClosedClients = b.halfClosedClients;
        this.maxWebSocketFrameBufferSize = b.maxWebSocketFrameBufferSize;
        this.maxWebSocketMessageSize = b.maxWebSocketMessageSize;
        this.upstreamLimits = UpstreamConnectionLimits.of(b.upstreamMaxRequestsPerConnection,
                b.upstreamMaxConnectionDuration, b.upstreamDrainTimeout);
        this.poolSharedMitmConnections = b.poolSharedMitmConnections;
        checkClusterBreakers(b.circuitBreakers, b.reverseRoutes);
        this.circuitBreakers = new UpstreamCircuitBreakers(b.circuitBreakers, stats.breakersOpen,
                (proxy, hostAndPort) -> stats.cluster(proxy, hostAndPort).name);
        this.poolPerRequestInMitm = b.poolSharedMitmConnections && b.poolPerRequestInMitm;
        this.idleConnectionTimeout = b.idleConnectionTimeout;
        this.connectTimeoutMs = b.connectTimeoutMs;
        if (b.fitMemoryLimit && b.agent != null) {
            throw new IllegalStateException("an agent cannot keep to a memory limit by itself (withFitMemoryLimit, --fit-memory-limit,"
                    + " fit_memory_limit): its connections to relays and for their requests have no limit that it could work out. Set the sysctls"
                    + " and the limit on open files of " + LimitLog.HOW_MUCH_MEMORY + " instead");
        }
        if (b.fitMemoryLimit && takesAgents(b.relay) && b.globalDownstreamMaxConnections >= 0) {
            throw new IllegalStateException("a relay that keeps to its memory limit by itself (withFitMemoryLimit, --fit-memory-limit,"
                    + " fit_memory_limit) works out how many clients and agents there may be: leave out the limit on client connections"
                    + " (withGlobalDownstreamMaxConnections, --global-downstream-max-connections, global_downstream_max_connections)");
        }
        SocketMemory memory = !b.fitMemoryLimit ? null : b.socketMemoryForTests != null ? b.socketMemoryForTests : SocketMemory.ofProcess();
        this.fit = memory == null ? null : memory.fit(maxHeap(), b.socketBuffers);
        this.socketBuffers = fit == null ? b.socketBuffers : fit.buffers();
        if (b.cloned && (fit != null || b.clonedFit != null) && (fit == null || b.clonedFit == null || b.sharedDownstreamLimits == null
                || !fit.buffers().sameSizes(b.clonedFit.buffers()))) {
            throw new IllegalStateException("a clone shares what the memory limit has room for with the server it was made from, by that"
                    + " one's limits and sizes of buffers (withFitMemoryLimit, --fit-memory-limit, fit_memory_limit): set the option, the"
                    + " sizes and the limits on the first server, and none of them on a clone");
        }
        this.heldBytes = new HeldBytes(HeldBytes.limit(b.maxHeldBodyBytes, Runtime.getRuntime().maxMemory()),
                () -> stats.http.heldBodyOverflow.inc());
        if (stats.enabled) {
            stats.registry.gauge("http." + name + ".held_body_bytes",
                    "Bytes of the bodies held whole now, as max_held_body_bytes counts them", heldBytes::held);
        }
        this.limitLog = new LimitLog(name, b.globalDownstreamMaxConnections < 0);
        this.requestHeadBytes = requestHeadBytes(b);
        boolean agentPorts = b.relay != null && (b.relay.tunnelPort() >= 0 || b.relay.invertingProxy() != null);
        long descriptors = b.descriptorsForTests != 0 ? b.descriptorsForTests : maxDescriptors();
        DownstreamConnectionLimits.Limits figures = DownstreamConnectionLimits.Limits.of(b.globalDownstreamMaxConnections,
                b.maxConnectionsPerClient, Runtime.getRuntime().maxMemory(),
                fit == null ? descriptors : fit.descriptors(descriptors, takesAgents(b.relay)), requestHeadBytes);
        boolean worked = b.globalDownstreamMaxConnections < 0;
        int agents = worked ? Math.max(1, figures.global() / 4) : figures.global();
        this.agentLimits = b.sharedAgentLimits != null ? b.sharedAgentLimits
                : new DownstreamConnectionLimits(new DownstreamConnectionLimits.Limits(agents, agents - agents / 4 * 3, 0, 0, 0, 0, true));
        this.downstreamLimits = b.sharedDownstreamLimits != null ? b.sharedDownstreamLimits
                : new DownstreamConnectionLimits(worked && agentPorts ? figures.lessAgents() : figures);
        java.util.function.Predicate<InetAddress> named = a -> among(b.sharedClientAddresses, a);
        java.util.function.Predicate<InetAddress> crowd = a -> a.isLoopbackAddress() || among(live().trustedProxies, a) || named.test(a);
        // (A limit per client set by hand counts every peer that was not named as many clients.)
        this.addresses = new DownstreamConnectionLimits.Listener(b.maxConnectionsPerClient >= 0 ? named : crowd, () -> live().trustedProxies);
        this.agentAddresses = new DownstreamConnectionLimits.Listener(crowd, () -> live().trustedProxies);
        this.overload = Overload.of(b.overloadManager, b.name, downstreamLimits);
        this.tlsHandshakeTimeout = b.tlsHandshakeTimeout;
        this.chainedProxyBackoff = b.chainedProxyBackoff;
        this.tracer = b.tracer;
        this.stripAltSvcH3 = b.stripsAltSvcH3();
        this.stripAltSvcH3Transparent = b.stripsAltSvcH3ForTransparent();
        this.transparentQuicPort = b.transparentQuicPort;
        this.transparentQuicKeys = b.transparentQuicPort >= 0 ? transparentQuicKeys(b.mitmManager) : null;
        this.tlsProtocols = b.tlsProtocols.isEmpty() ? null : b.tlsProtocols.toArray(String[]::new);
        this.readLimiter = new RateLimiter(b.readThrottleBytesPerSecond);
        this.writeLimiter = new RateLimiter(b.writeThrottleBytesPerSecond);
        b.activityTrackers.forEach(trackers::add);
        this.http2 = b.offersHttp2();
        this.http2Upstream = b.offersHttp2Upstream();
        this.http2Cleartext = b.http2Cleartext || b.http2CleartextOnly;
        this.http2CleartextOnly = b.http2CleartextOnly;
        this.http2Options = b.http2Options;
        this.frameInterceptor = b.frameInterceptor;
        this.hookFailures = new HookFailures(b.hookFailureModeAllow);
        this.tcpInterceptor = b.tcpInterceptor;
        this.udpInterceptor = b.udpInterceptor;
        this.quicInterceptor = b.quicInterceptor;
        b.quicFraming.validate();
        this.quicFraming = b.quicFraming;
        // A forward proxy's: on its HTTP/3 listener and its TCP listener with HTTP/3, on its TCP
        // listener alone with withConnectUdp.
        this.connectUdpTemplate = (b.http3 || b.connectUdp) && reverseProxy == null
                ? ConnectUdpTemplate.parse(b.http3Options.connectUdpTemplate()) : null;
        // Created only when enabled: the class needs the codec.
        this.http2Origins = http2Upstream ? new Http2Origins(this) : null;
        this.http2Proxies = Http2Support.available() ? Http2Origins.forChainedProxies(this) : null;
        this.http3 = b.http3;
        this.http3Options = b.http3Options;
        // Created only when enabled: the class needs the quic module.
        this.http3Origins = b.http3Upstream ? new Http3Origins(this, b.http3UpstreamHosts) : null;
        this.drainTime = b.drainTime;
        this.drainStrategy = b.drainStrategy;
        this.healthCheckPath = b.healthCheckPath;
        this.healthCheckPassThrough = b.healthCheckPassThrough;
        if (Boolean.TRUE.equals(b.http2) && mitmManager == null && sslContextSource == null) {
            // Only when asked for: on by default, it has nothing to do on a plain forward proxy.
            LOG.log(Level.WARNING, "HTTP/2 is enabled but nothing is intercepted (no withManInTheMiddle / --mitm):"
                    + " clients are only offered HTTP/2 inside intercepted TLS sessions");
        }
        this.tunnel = tunnelService(b);
        this.tunnels = tunnel instanceof TunnelListener listener ? listener.registry() : null;
        // Last: it may start a thread, which a start refused above would leave behind.
        this.pool = b.sharedServerConnectionPool
                ? new SharedConnectionPool(b.maxConnectionsPerHost, b.maxConnections, b.poolIdleTimeout, upstreamLimits)
                : null;
    }

    /**
     * What a relay or an agent needs (withRelay, withAgent), checked before anything starts: one
     * role, the http2-codec module that carries the tunnels, and no listener mode that conflicts.
     */
    /**
     * Whether a connection to {@code address}, which the strict DNS cluster endpoint {@code name}
     * answered, would be allowed.
     */
    /**
     * {@code hostsAndPorts} are no cluster's members now: chooses the connections to them there are
     * ({@link ClusterDns.Retirer}), and returns what closes those no exchange has (the others close
     * as their exchanges end). A failure with one is logged and the others still close.
     */
    private Runnable leftClusters(ClusterDns.Gone hostsAndPorts) {
        List<Runnable> closing = new java.util.ArrayList<>();
        try {
            if (pool != null) closing.add(pool.retiring(hostsAndPorts));
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "retiring the pooled connections to " + hostsAndPorts + " failed", e);
        }
        try {
            if (http2Origins != null) closing.add(http2Origins.retiring(hostsAndPorts));
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "retiring the HTTP/2 connections to " + hostsAndPorts + " failed", e);
        }
        for (ClientConnection c : connections) {
            try {
                closing.add(c.leftClusters(hostsAndPorts));
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "retiring a client's connections to " + hostsAndPorts + " failed", e);
            }
        }
        return () -> ServerConnection.forEachOnItsOwn(closing, Runnable::run);
    }

    /**
     * One active health check of a cluster's member ({@link ClusterHealth}), sent the way its
     * requests go ({@link HealthProbes}): null if it passed, else why not.
     */
    private String checkMember(ClusterBalancer cluster, ClusterBalancer.Member member,
            org.microproxy.UpstreamCluster.HealthCheck check, long deadline) throws IOException {
        // (By the settings it is in: those of a reload are not in use while its new clusters are checked.)
        LiveSettings next = preparing;
        if (next != null && !live.routes.balancers().contains(cluster) && next.routes.balancers().contains(cluster)) {
            return decisions.by(next).call(() -> checkMember(member, check, deadline));
        }
        return checkMember(member, check, deadline);
    }

    private void refuseSelf(DefaultHttpProxyServerBootstrap config) {
        InetSocketAddress requested = boundAddress != null ? boundAddress : config.address();
        destinations.refuseConfiguredSelf(java.util.Arrays.asList(requested, config.adminAddress, config.statsAddress));
    }

    /** The settings of a reload whose clusters are being made ready; null for none. */
    private volatile LiveSettings preparing;

    /** Clusters that are looked up and checked: put in use, or given up. */
    private record ReadyClusters(Runnable use, Runnable abandon) {}

    /** What the clusters of {@code now}, settings not in use yet, need before they are; null without routes. */
    private ReadyClusters prepareClusters(LiveSettings before, LiveSettings now, List<String> unhealthy) {
        if (now.routes == null) return new ReadyClusters(() -> { }, () -> { });
        List<ClusterBalancer> clusters = now.routes.balancers();
        preparing = now;
        try {
            decisions.by(now).run(() -> {
                refuseSelf(now.config);
                destinations.warnOfServers(now.config.reverseRoutes);
            });
            ClusterDns.Prepared names = clusterDns.prepare(clusters,
                    (name, address) -> decisions.by(now).call(() -> admitsMember(name, address)));
            ClusterHealth.Prepared checks = clusterHealth.prepare(clusters);
            unhealthy.addAll(checks.unhealthy());
            return new ReadyClusters(() -> {
                Runnable retire = clusterDns.use(names);
                clusterHealth.use(checks);
                clusterStats(before.routes.balancers(), clusters, names, checks);
                retire.run();
            }, () -> clusterHealth.abandon(checks));
        } finally {
            preparing = null;
        }
    }

    /** The stats of clusters that are gone, or are others by now, go; the new ones' come. */
    private void clusterStats(List<ClusterBalancer> before, List<ClusterBalancer> now, ClusterDns.Prepared names,
            ClusterHealth.Prepared checks) {
        for (ClusterBalancer b : now) stats.routes(b.name());
        if (!stats.enabled) return;
        for (ClusterBalancer b : before) {
            if (now.contains(b)) continue;
            String p = "cluster." + org.microproxy.stats.TagExtractor.sanitize(b.name()) + ".";
            for (List<String> metrics : List.of(ClusterDns.METRICS, ClusterHealth.METRICS, RouteTable.METRICS)) {
                for (String m : metrics) stats.registry.remove(p + m);
            }
        }
        ClusterDns.register(stats.registry, names.made());
        ClusterHealth.register(stats.registry, checks.made());
        RouteTable.register(stats.registry, now.stream().filter(b -> !before.contains(b)).toList());
    }

    private String checkMember(ClusterBalancer.Member member, org.microproxy.UpstreamCluster.HealthCheck check,
            long deadline) throws IOException {
        HealthProbes.Dial dial = HealthProbes.Dial.of(this, member);
        if (check.sni() != null) dial = dial.withIdentity(org.microproxy.TlsServerIdentity.of(check.sni()));
        if (check.type() == org.microproxy.UpstreamCluster.HealthCheck.Type.TCP) {
            return HealthProbes.tcp(this, dial, check.send(), check.receive(), deadline);
        }
        if (check.type() == org.microproxy.UpstreamCluster.HealthCheck.Type.GRPC) {
            return HealthProbes.grpc(this, dial, check.serviceName(), check.authority(), deadline);
        }
        int status = HealthProbes.http(this, dial, check.path(), check.host(), deadline);
        return check.expects(status) ? null : "status " + status;
    }

    /** Whether {@code hostAndPort} is a member of any of the routes' clusters now. */
    boolean clusterMember(String hostAndPort) {
        for (ClusterBalancer b : live().routes.balancers()) {
            if (b.has(hostAndPort)) return true;
        }
        return false;
    }

    private boolean admitsMember(String name, InetSocketAddress address) {
        try {
            destinations.admitMember(name, address);
            return true;
        } catch (DestinationDeniedException e) {
            return false;
        }
    }

    /** Whether {@code b} caches responses: {@code withHttpCache}, or an HTTP cache among its filters. */
    private static boolean caches(DefaultHttpProxyServerBootstrap b) {
        if (b.httpCache != null || b.filtersSource instanceof org.microproxy.cache.HttpCache) return true;
        return b.filtersSource instanceof HttpFiltersChain chain
                && chain.sources().stream().anyMatch(org.microproxy.cache.HttpCache.class::isInstance);
    }

    /** Whether {@code b} has a cache that keeps pages of one user, behind a login or a cookie. */
    static boolean cachesForOneUser(DefaultHttpProxyServerBootstrap b) {
        java.util.stream.Stream<HttpFiltersSource> sources = b.filtersSource instanceof HttpFiltersChain chain
                ? chain.sources().stream() : java.util.stream.Stream.of(b.filtersSource);
        return b.httpCache != null && !b.httpCache.isShared() || sources.anyMatch(
                s -> s instanceof org.microproxy.cache.HttpCache cache && !cache.isShared());
    }

    /** Refuses cookie jars per user where nobody says who the users are. */
    private static void checkStickyCookies(DefaultHttpProxyServerBootstrap b) {
        StickyCookie sticky = StickyCookie.find(b.filtersSource);
        if (sticky == null || sticky.isSharedByAllClients() || b.proxyAuthenticator != null
                || b.agent == null && AdminServer.isLoopback(b.address())) {
            return;
        }
        throw new IllegalStateException("sticky cookies (--stickycookie, StickyCookie) are kept per user, and the proxy"
                + (b.agent != null ? " would serve a relay's users" : " would listen on " + AdminServer.hostPort(b.address()))
                + " without a login of its own that tells them apart. Set"
                + " --proxy-auth-file (withProxyAuthenticator), listen on a loopback address, or pass"
                + " --stickycookie-shared (StickyCookie.sharedByAllClients) for one jar that gives every client the"
                + " logins of all others");
    }

    /** Refuses a reload that makes somebody else the one user of a cache for one ({@link #checkSingleUserCache}). */
    private static void checkSameUser(DefaultHttpProxyServerBootstrap from, DefaultHttpProxyServerBootstrap to) {
        if (Objects.equals(from.proxyAuthenticator, to.proxyAuthenticator) || !cachesForOneUser(to)) return;
        throw new IllegalStateException("nothing was changed: a cache for a single user (--cache-single-user,"
                + " cache_single_user, HttpCache.Builder.shared(false)) has that user's pages, so the login changes only with"
                + " a restart");
    }

    /** Refuses settings that do not go together, of a start and of a reload alike. */
    private static void checkTogether(DefaultHttpProxyServerBootstrap b) {
        checkRoutes(b);
        if (b.forwardedHost && b.forwardedHeaders != org.microproxy.ForwardedHeadersAction.SET) {
            throw new IllegalStateException("the client's Host is sent (withForwardedHost, --forwarded-host, forwarded_host) only"
                    + " with withForwardedHeaders(SET), --forwarded-headers set");
        }
        if (b.chainProxyManager instanceof org.microproxy.UpstreamProxyManager upstream && upstream.usesHttp2()
                && !Http2Support.available()) {
            throw new IllegalStateException("an h2:// or h2c:// upstream proxy needs the http2-codec module"
                    + " (io.github.mahmoudimus:http2-codec) on the class path; add its jar to the class path or"
                    + " use the microproxy-starlark -all jar, which bundles it");
        }
        checkSingleUserCache(b);
        checkTunnels(b);
        checkClusterBreakers(b.circuitBreakers, b.reverseRoutes);
    }

    /**
     * Refuses a cache that keeps one user's pages ({@link org.microproxy.cache.HttpCache.Builder#shared}
     * false) where the proxy may have more: it gives them to every client.
     */
    private static void checkSingleUserCache(DefaultHttpProxyServerBootstrap b) {
        if (!cachesForOneUser(b)) return;
        String others = otherUsers(b);
        if (others == null) return;
        throw new IllegalStateException("a cache for a single user (--cache-single-user, cache_single_user,"
                + " HttpCache.Builder.shared(false)) gives the pages behind one client's login or cookie to every client. "
                + others);
    }

    /** Why the proxy may serve more people than one; null if it does not. */
    static String otherUsers(DefaultHttpProxyServerBootstrap b) {
        // (HTTP/3 and transparent QUIC listen on the main listener's address; these two bring others' requests.)
        if (b.agent != null) return "An agent's requests come from its relay's users: leave the option out";
        if (b.groups != null) return "A proxy with groups has the users of all of them: leave the option out";
        if (b.proxyProtocolMode != ProxyProtocolMode.OFF) {
            return "A proxy that takes PROXY headers has a load balancer's clients: leave the option out";
        }
        if (!b.jwtProviders.isEmpty()) return "JSON Web Tokens tell users apart: leave the option out";
        if (b.proxyAuthenticator == null) {
            InetSocketAddress address = b.address();
            return address.getAddress() != null && address.getAddress().isLoopbackAddress() ? null
                    : "This proxy listens beyond loopback and asks for no login: listen on loopback, or give it a login with"
                            + " one user (--proxy-auth-file)";
        }
        int users = b.proxyAuthenticator.credentials().size();
        if (users == 1) return null;
        return (users == 0 ? "This proxy's authenticator does not say who its users are (ProxyAuthenticator.credentials)"
                : "This proxy's login has " + users + " users") + ": leave the option out, or have one user";
    }

    /** The host a client that names none is taken to want: the first a route names, else the first endpoint's. */
    private static String firstHost(org.microproxy.ReverseRoutes routes) {
        return routes.routes().stream().flatMap(r -> r.host().stream()).findFirst()
                .or(() -> routes.clusters().stream().findFirst().map(c -> c.endpoints().getFirst().host())).orElse(null);
    }

    /** Refuses a bootstrap whose routes and providers of tokens leave a route open that may not be meant to be. */
    private static void checkJwt(DefaultHttpProxyServerBootstrap b) {
        java.util.Set<String> names = new java.util.TreeSet<>();
        for (org.microproxy.JwtProvider p : b.jwtProviders) names.add(p.name());
        String settings = "(withJwtProviders, --jwt-provider, jwt_provider.<name>)";
        if (b.reverseRoutes == null) {
            if (names.isEmpty()) return;
            throw new IllegalStateException("JWT providers " + settings + " check a reverse proxy's requests by its"
                    + " routes, and there are none (withReverseRoutes, " + RouteSettings.ROUTE_NAMES + ")");
        }
        for (org.microproxy.ReverseRoutes.Route r : b.reverseRoutes.routes()) {
            if (r.jwt().isEmpty() && !names.isEmpty() && !r.clusters().isEmpty()) {
                throw new IllegalStateException("the route \"" + r + "\" does not say which tokens it needs, and there are"
                        + " JWT providers " + settings + ": add jwt:<provider>, or jwt:none if anyone may use it");
            }
            for (String p : r.jwt().map(org.microproxy.ReverseRoutes.JwtRule::providers).orElse(java.util.List.of())) {
                if (!names.contains(p)) {
                    throw new IllegalStateException("the route \"" + r + "\" names the JWT provider " + p + ", which there is"
                            + " none of " + settings + (names.isEmpty() ? "" : "; there are: " + String.join(", ", names)));
                }
            }
        }
        java.util.List<org.microproxy.ReverseRoutes.Route> routes = b.reverseRoutes.routes();
        for (org.microproxy.ReverseRoutes.Route r : routes) {
            org.microproxy.ReverseRoutes.Route to = r.jwtClientChooses() ? null : RouteTable.alwaysTo(routes, r);
            if (to != null) {
                throw new IllegalStateException("the route \"" + r + "\" rewrites its requests' paths into those of the route \""
                        + to + "\", which asks for other tokens: give both the same jwt:, or add jwt_client_chooses:true to the first"
                        + " if that is meant, as for a page that is open under another name");
            }
        }
        for (int i = 0; i < routes.size(); i++) {
            for (org.microproxy.ReverseRoutes.Route later : routes.subList(i + 1, routes.size())) {
                String how = RouteTable.walkedRound(routes.get(i), later, b.keepHostHeader);
                if (how == null) continue;
                String both = "the routes \"" + routes.get(i) + "\" and \"" + later + "\" ask for different tokens, and a"
                        + " client chooses between them by " + how;
                if (!routes.get(i).jwtClientChooses()) {
                    throw new IllegalStateException(both + ": give both the same jwt:, or say jwt_client_chooses:true on"
                            + " the first if that is meant, as when a filter sets the header and removes the client's");
                }
                // (Warned of: SecurityWarnings.)
            }
        }
    }

    /** Refuses a bootstrap whose routes ({@code withReverseRoutes}) cannot be served. */
    private static void checkRoutes(DefaultHttpProxyServerBootstrap b) {
        checkJwt(b);
        if (b.reverseRoutes == null) return;
        String other = b.relay != null ? "a relay (withRelay, --mode relay), whose requests go down its agents' tunnels"
                : b.agent != null ? "an agent (withAgent, --mode agent:<uri>), whose requests go to its one target"
                : b.reverseProxy != null ? "a single upstream (withReverseProxy, --reverse, --mode, mode: "
                        + b.reverseProxy + ")" : null;
        if (other != null) {
            throw new IllegalStateException("reverse proxy routes (withReverseRoutes, " + RouteSettings.ROUTE_NAMES
                    + ") cannot be combined with " + other);
        }
        if (caches(b) && routesByHeader(b)) {
            throw new IllegalStateException("a route by header (ReverseRoutes.RouteBuilder.header, header: in "
                    + RouteSettings.ROUTE_NAMES + ") cannot be combined"
                    + " with the HTTP cache (withHttpCache), which answers before routing and from entries keyed on"
                    + " the URL: one cluster's response could answer a request for another");
        }
        if (caches(b) && routesByScheme(b)) {
            throw new IllegalStateException("a route by scheme (ReverseRoutes.RouteBuilder.scheme, scheme: in "
                    + RouteSettings.ROUTE_NAMES + ") cannot be combined with the HTTP cache (withHttpCache) and trusted"
                    + " proxies (withTrustedProxies) or HTTP/3 (withHttp3): the cache answers before routing, and"
                    + " tells http from https by the connection alone");
        }
        for (org.microproxy.UpstreamCluster cluster : b.reverseRoutes.clusters()) {
            org.microproxy.UpstreamCluster.HealthCheck check = cluster.healthCheck();
            if (check != null && check.type() == org.microproxy.UpstreamCluster.HealthCheck.Type.GRPC
                    && !Http2Support.available()) {
                throw new IllegalStateException("the cluster " + cluster.name() + " (" + RouteSettings.CLUSTER_NAMES
                        + ") has a gRPC health check, which speaks HTTP/2 and needs the http2-codec module"
                        + " (io.github.mahmoudimus:http2-codec) on the class path; add its jar to the class path or"
                        + " use the microproxy-starlark -all jar, which bundles it");
            }
            if (!cluster.scheme().equals("h2c") || b.offersHttp2Upstream()) continue;
            throw new IllegalStateException("the h2c cluster " + cluster.name() + " (" + RouteSettings.CLUSTER_NAMES + ") " + (Http2Support.available()
                    ? "is spoken to in HTTP/2 only, so HTTP/2 to servers (withHttp2Upstream, --http2-upstream,"
                            + " http2_upstream) cannot be off"
                    : "needs the http2-codec module (io.github.mahmoudimus:http2-codec) on the class path; add its"
                            + " jar to the class path or use the microproxy-starlark -all jar, which bundles it"));
        }
    }

    /** Whether more than a request's URL decides where it goes, or who may have the answer. */
    static boolean routesBeyondUrl(DefaultHttpProxyServerBootstrap b) {
        return routesByHeader(b) || routesByScheme(b)
                || b.relay != null && (routesByMore(b.relay) || restrictsAccess(b.relay));
    }

    /** Whether a route goes by a client's scheme that the URL the filters see does not have: a hop's word, or HTTP/3's. */
    private static boolean routesByScheme(DefaultHttpProxyServerBootstrap b) {
        return b.reverseRoutes != null && (!b.trustedProxies.none() || b.http3)
                && b.reverseRoutes.routes().stream().anyMatch(r -> r.scheme().isPresent());
    }

    private static boolean routesByHeader(DefaultHttpProxyServerBootstrap b) {
        return b.reverseRoutes != null && b.reverseRoutes.routes().stream().anyMatch(r -> !r.headers().isEmpty());
    }

    private static boolean restrictsAccess(RelayOptions relay) {
        return relay.userAuthenticator() != null
                || relay.backendAccess().values().stream().anyMatch(a -> !(a instanceof RelayOptions.Access.Public));
    }

    private static boolean routesByMore(RelayOptions relay) {
        return relay.routes().stream().anyMatch(r -> r instanceof RelayOptions.Route.Header
                || r instanceof RelayOptions.Route.Flow);
    }

    private static void checkTunnels(DefaultHttpProxyServerBootstrap b) {
        if (b.relay == null && b.agent == null) return;
        if (b.relay != null && b.agent != null) {
            throw new IllegalStateException("a proxy is a relay (withRelay) or an agent (withAgent), not both");
        }
        String role = b.relay != null ? "a relay (withRelay)" : "an agent (withAgent)";
        if (!Http2Support.available()) {
            throw new IllegalStateException(role + " carries its tunnels over HTTP/2, but the http2-codec module"
                    + " (io.github.mahmoudimus:http2-codec) is not on the class path; add its jar to the class path or"
                    + " use the microproxy-starlark -all jar, which bundles it");
        }
        if (b.socksServer || b.socksDetection || b.transparent) {
            throw new IllegalStateException(role + " serves neither SOCKS clients (withSocksServer, withSocksDetection)"
                    + " nor transparent ones (withTransparent)");
        }
        if (b.relay != null) {
            RelayOptions relay = b.relay;
            if (b.reverseProxy != null) {
                throw new IllegalStateException("a relay (withRelay) sends requests down its agents' tunnels, not to a"
                        + " reverse proxy upstream (withReverseProxy " + b.reverseProxy + ")");
            }
            if (b.proxyAuthenticator != null
                    && (relay.userAuthenticator() != null || !relay.backendAccess().isEmpty())) {
                throw new IllegalStateException("a relay's per-backend user authentication or access rules"
                        + " (RelayOptions.Builder.userAuthenticator, RelayOptions.Builder.backend) cannot be combined"
                        + " with withProxyAuthenticator, which challenges every backend before routing with 407;"
                        + " use RelayOptions.Builder.userAuthenticator alone for per-backend authentication");
            }
            if (restrictsAccess(relay) && caches(b)) {
                throw new IllegalStateException("a relay's per-backend user authentication or access rules run after"
                        + " routing, while the HTTP cache (withHttpCache, --cache-dir, --cache-memory) answers before"
                        + " routing and would serve cached responses without checking access; drop the cache or"
                        + " authenticate every request before routing with withProxyAuthenticator");
            }
            if (routesByMore(relay) && caches(b)) {
                // The cache keys its entries on the request's URL (Host and path), which host and path
                // routes route by; a header or flow route picks a backend the key does not name.
                throw new IllegalStateException("a relay's header route or flow route (RelayOptions.Route.header"
                        + " or flow, --tunnel-routes header or flow) picks a backend that the HTTP cache"
                        + " (withHttpCache, --cache-dir, --cache-memory) does not key its entries on, so it would"
                        + " answer requests routed to one backend with another's responses; drop the cache or the"
                        + " route");
            }
            if (relay.tunnelPort() < 0 && relay.invertingProxy() == null && relay.tls() != null) {
                throw new IllegalStateException("RelayOptions.tls is the TLS of a separate tunnel port"
                        + " (RelayOptions.Builder.tunnelPort); agents on the listener use its TLS (withSslContextSource)");
            }
            if ((relay.tunnelPort() < 0 && relay.invertingProxy() == null || relay.sameListener()) && b.http2CleartextOnly) {
                throw new IllegalStateException("agents upgrade with HTTP/1.1, which an h2c-only listener"
                        + " (withHttp2CleartextOnly) does not serve; give them a tunnel port (RelayOptions.Builder.tunnelPort)");
            }
            if (relay.sameListener() && b.sslContextSource == null && !relay.allowPlaintextForTests()) {
                // A tunnel port's own TLS (RelayOptions.tls) does not cover the user listener.
                throw new IllegalStateException("agents on the user listener (RelayOptions.Builder.sameListener,"
                        + " --tunnel-same-listener) send their credentials inside its TLS: give the listener TLS"
                        + " (withSslContextSource, --listener-keystore)");
            }
            SslContextSource agentTls = relay.tls() != null ? relay.tls() : b.sslContextSource;
            if (agentTls == null && !relay.allowPlaintextForTests()) {
                throw new IllegalStateException("a relay takes agents' credentials only inside TLS: give the listener TLS"
                        + " (withSslContextSource) or the tunnel port its own (RelayOptions.Builder.tls)");
            }
            checkKeepaliveBelowIdleTimeout(relay, b.idleConnectionTimeout, IllegalStateException::new);
            if (b.http3 && b.sslContextSource == null) {
                throw new IllegalStateException("a relay (withRelay) serves HTTP/3 (withHttp3, --http3, http3) only next"
                        + " to its TLS listener (withSslContextSource, --listener-keystore)");
            }
            if (b.mitmManager != null || b.connectUdp) {
                // As a reverse proxy, it intercepts no CONNECT (it sends them down its agents' tunnels) and
                // serves no CONNECT-UDP: nothing to intercept or relay.
                LOG.log(Level.WARNING, "a relay (withRelay) serves its users as an origin: it intercepts no CONNECT"
                        + " (it sends them to the TCP ports its agents allow), so {0} off",
                        b.mitmManager != null && b.connectUdp ? "MITM and CONNECT-UDP are"
                        : b.mitmManager != null ? "MITM (withManInTheMiddle) is" : "CONNECT-UDP (withConnectUdp) is");
            }
        } else {
            AgentOptions agent = b.agent;
            ReverseProxyMode target = agent.target() != null ? agent.target() : b.reverseProxy;
            if (target == null) {
                throw new IllegalStateException("an agent (withAgent) needs a target to send its requests to"
                        + " (AgentOptions.Builder.target, or withReverseProxy)");
            }
            if (agent.target() != null && b.reverseProxy != null && !agent.target().equals(b.reverseProxy)) {
                throw new IllegalStateException("the agent's target " + agent.target()
                        + " differs from the reverse proxy upstream " + b.reverseProxy + "; set one of them");
            }
            if (target.rawTcp()) {
                throw new IllegalStateException("an agent's target is an http://, https:// or h2c:// backend, not "
                        + target);
            }
            if (b.sslContextSource != null) {
                throw new IllegalStateException("an agent (withAgent) serves its tunnels inside the TLS it dials, so its"
                        + " listener has no TLS of its own (withSslContextSource)");
            }
            if (!TunnelHandshake.isBackendName(agent.backend())) {
                throw new IllegalStateException("an agent's backend name goes in " + TunnelHandshake.BACKEND_HEADER
                        + ", which takes 1 to 63 of a-z, 0-9 and '-', starting with a letter or digit ('_' is not"
                        + " allowed there): \"" + agent.backend() + "\"");
            }
            if (b.proxyProtocolMode != ProxyProtocolMode.OFF) {
                throw new IllegalStateException("an agent (withAgent) reads HTTP/2 from its relay on each tunnel, which"
                        + " carries no PROXY protocol header (withAcceptProxyProtocol)");
            }
        }
    }

    /**
     * The relay's or agent's tunnels, or null when the proxy is neither (or a relay with no place
     * for its agents: no tunnel port, not the user listener, no port of inverting-proxy agents).
     */
    private TunnelService tunnelService(DefaultHttpProxyServerBootstrap b) {
        if (b.tunnelServiceForTests != null) return b.tunnelServiceForTests.apply(this);
        if (b.agent != null) return new TunnelAgent(this, b.agent);
        if (b.relay != null && (b.relay.tunnelPort() >= 0 || b.relay.sameListener()
                || b.relay.invertingProxy() != null)) {
            return new TunnelListener(this, b.relay);
        }
        return null;
    }

    /** Stops the tunnels, if any, logging rather than throwing: stopping goes on regardless. */
    private void stopTunnel(Duration drain) {
        TunnelService t = tunnel;
        if (t == null) return;
        tunnelLock.lock();
        try {
            try {
                t.stop(drain);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "stopping the reverse tunnels failed", e);
            }
        } finally {
            tunnelLock.unlock();
        }
    }

    /**
     * Closes the tunnels that run on streams of client connections ({@link
     * TunnelListener#closeCarried}), so that their agents get a GOAWAY before those connections close.
     */
    private void closeCarriedTunnels() {
        if (tunnel instanceof TunnelListener t) t.closeCarried();
    }

    /**
     * Waits up to {@code nanos} for the client connections to end; those that carry only agents'
     * tunnels are not waited for, as an HTTP/1.1 agent's connection, no longer a client's, is not.
     *
     * @return whether they ended, or an {@link #abort()} ended the wait
     */
    private boolean awaitConnections(long nanos) throws InterruptedException {
        boolean tunnelsToo = relay != null && relay.sameListener();
        long start = System.nanoTime();
        while (true) {
            long left = nanos - (System.nanoTime() - start);
            if (executor.awaitTermination(Math.max(0, Math.min(left, TimeUnit.MILLISECONDS.toNanos(20))),
                    TimeUnit.NANOSECONDS)) {
                return true;
            }
            if (aborted) return true;
            if (tunnelsToo && !connections.isEmpty() && connections.stream().allMatch(ClientConnection::onlyTunnels)) return true;
            if (left <= 0) return false;
        }
    }

    /** Stops the tunnels, if any, accepting new ones, logging rather than throwing. */
    private void stopAcceptingTunnels() {
        TunnelService t = tunnel;
        if (t == null) return;
        tunnelLock.lock();
        try {
            try {
                t.stopAccepting();
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "stopping the reverse tunnels' accepting failed", e);
            }
        } finally {
            tunnelLock.unlock();
        }
    }

    /** Starts the tunnels, if any. */
    private void startTunnel() {
        TunnelService t = tunnel;
        if (t == null) return;
        tunnelLock.lock();
        try {
            t.start();
        } finally {
            tunnelLock.unlock();
        }
    }

    /**
     * Where the HTTP/3 listener's certificate comes from: the TLS listener's source, as {@link
     * KeyMaterial}, or else the CA of a {@link CertificateAuthorityMitmManager}, which issues one for
     * the name the client asks for (the upstream's host when it asks for none).
     */
    private static Function<String, KeyMaterial> http3Keys(DefaultHttpProxyServerBootstrap b, Supplier<String> upstreamHost) {
        if (b.sslContextSource != null) {
            SslContextSource source = b.sslContextSource;
            // (CertificateFiles has some, which it may give for their own names only.)
            if (!(source instanceof CertificateFiles) && source.getKeyMaterial(upstreamHost(b)) == null
                    && source.getKeyMaterial(null) == null) {
                throw new IllegalStateException("HTTP/3 needs the TLS listener's certificate and key, but its "
                        + source.getClass().getName() + " provides none (SslContextSource.getKeyMaterial); use a"
                        + " KeyStoreSslContextSource or SelfSignedSslContextSource, or implement getKeyMaterial");
            }
            return sni -> {
                KeyMaterial key = source.getKeyMaterial(sni);
                return key != null ? key : source.getKeyMaterial(null);
            };
        }
        if (b.mitmManager instanceof CertificateAuthorityMitmManager ca) {
            return sni -> {
                String name = sni != null && !sni.isEmpty() ? sni : upstreamHost.get();
                return name == null ? null : ca.keyMaterialFor(name);
            };
        }
        throw new IllegalStateException("HTTP/3 needs a certificate: a TLS listener (withSslContextSource, or"
                + " --listener-keystore) whose SslContextSource provides its key material, or a"
                + " CertificateAuthorityMitmManager (--mitm) to issue one");
    }

    /** The host of a reverse proxy's upstream, or of its first route; null for none. */
    private static String upstreamHost(DefaultHttpProxyServerBootstrap b) {
        return b.reverseProxy != null ? b.reverseProxy.host() : b.reverseRoutes != null ? firstHost(b.reverseRoutes) : null;
    }

    /**
     * Refuses QUIC next to a TLS listener whose source requires client certificates by itself
     * ({@link SslContextSource#configure}), which only its TCP clients would then need, or may do so.
     *
     * @return the listener's TLS context as it was looked at, null without one
     */
    private static SSLContext checkClientCertificates(DefaultHttpProxyServerBootstrap b) {
        if (b.sslContextSource == null) return null;
        SSLContext context = b.sslContextSource.getSslContext();
        if (!b.http3 && b.transparentQuicPort < 0 || b.requiresClientCertificates()) return context;
        String configure = b.sslContextSource.getClass().getName() + ".configure";
        String instead = ": clients over QUIC (HTTP/3: withHttp3, --http3, http3; transparent QUIC:"
                + " withTransparentQuicPort, --transparent-quic-port, transparent_quic_port) would be served without one."
                + " Require them with withAuthenticateSslClients(true), or turn QUIC off";
        boolean required;
        try (SSLSocket probe = (SSLSocket) context.getSocketFactory().createSocket()) {
            probe.setUseClientMode(false);
            b.sslContextSource.configure(probe, false);
            required = probe.getNeedClientAuth();
        } catch (IOException | RuntimeException e) {
            throw new IllegalStateException(configure + " failed for a socket that is not connected (" + e + "), so whether"
                    + " it requires client certificates, of TCP clients only, is not known" + instead, e);
        }
        if (required) {
            throw new IllegalStateException(configure + " requires client certificates of TCP clients only" + instead);
        }
        return context;
    }

    /**
     * What a client's certificate is verified with over HTTP/3: the trust manager of the TLS
     * listener's context, asked for at each handshake as the context is for each TCP client. It
     * checks the chain without the connection ({@link X509TrustManager#checkClientTrusted}): the
     * JDK's then applies the algorithms disabled for certificates, not also those disabled for TLS.
     *
     * @throws IllegalStateException if the context's trust manager is not known
     */
    private static X509TrustManager http3ClientTrust(SslContextSource source) {
        if (SslContexts.trustManagerOf(source.getSslContext()) == null) {
            throw new IllegalStateException("the listener requires client certificates (withAuthenticateSslClients), and"
                    + " HTTP/3 (withHttp3, --http3, http3) cannot verify them: how the SSLContext of "
                    + source.getClass().getName() + " does is not known; make the context with SslContexts, or turn"
                    + " HTTP/3 off");
        }
        return new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                X509TrustManager trust = SslContexts.trustManagerOf(source.getSslContext());
                if (trust == null) throw new CertificateException("the SSLContext's trust manager is not known");
                trust.checkClientTrusted(chain, authType);
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                throw new CertificateException("for clients' certificates only");
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
    }

    /**
     * Where the transparent QUIC listener's certificates come from: the CA of a {@link
     * CertificateAuthorityMitmManager}, which issues one for the client's SNI; null without one, when
     * every flow is relayed.
     */
    private static Function<String, KeyMaterial> transparentQuicKeys(MitmManager manager) {
        if (manager instanceof CertificateAuthorityMitmManager ca) {
            return sni -> sni == null || sni.isEmpty() ? null : ca.keyMaterialFor(sni);
        }
        if (manager != null) {
            LOG.log(Level.WARNING, "the transparent QUIC listener intercepts only with a CertificateAuthorityMitmManager"
                    + " (--mitm), which issues the certificates QUIC needs; " + manager.getClass().getName()
                    + " does not, so every QUIC flow is relayed");
        }
        return null;
    }

    /**
     * Starts a proxy configuration with default settings.
     *
     * @return a new proxy bootstrap
     */
    public static HttpProxyServerBootstrap bootstrap() {
        return new DefaultHttpProxyServerBootstrap();
    }

    /**
     * Loads a proxy configuration from a properties file.
     *
     * @param path the properties file to read
     * @return a bootstrap initialized from the properties file
     * @throws IOException if the properties file cannot be read
     */
    public static HttpProxyServerBootstrap bootstrapFromFile(Path path) throws IOException {
        return DefaultHttpProxyServerBootstrap.fromProperties(path);
    }

    HttpProxyServer start() {
        if (tunnel == null && (config.relay != null || config.agent != null)) {
            failedToStart(() -> {
                if (pool != null) pool.closeAll();
                state.set(ServerState.STOPPED);
            });
            throw new UnsupportedOperationException(config.relay != null
                    ? "the relay (withRelay) takes its agents on a tunnel port of its own (RelayOptions.Builder.tunnelPort,"
                            + " --tunnel-port, tunnel_port), or on the proxy's listener when asked to"
                            + " (RelayOptions.Builder.sameListener, --tunnel-same-listener, tunnel_same_listener): give it"
                            + " one or both"
                    : "the agent (withAgent) is not available yet: reverse tunnels are not implemented in this version");
        }
        if (acceptProxyProtocol && proxyProtocolTrustedSources.none()) {
            failedToStart(() -> {
                if (pool != null) pool.closeAll();
                state.set(ServerState.STOPPED);
            });
            throw new IllegalStateException("PROXY protocol headers are accepted (--accept-proxy-protocol,"
                    + " --proxy-protocol-mode, withAcceptProxyProtocol) without saying from whom: any client could claim any"
                    + " address, which limits, logs and rules then believe. Name the load balancers with"
                    + " --proxy-protocol-trusted-sources (proxy_protocol_trusted_sources, withProxyProtocolTrustedSources),"
                    + " as addresses or CIDR blocks, or say any if a firewall lets nobody else in");
        }
        try {
            checkStickyCookies(config);
        } catch (IllegalStateException e) {
            failedToStart(() -> {
                if (pool != null) pool.closeAll();
                state.set(ServerState.STOPPED);
            });
            throw e;
        }
        if (config.adminAddress != null) {
            // Before anything binds or starts: an admin that can stop the proxy needs a token off loopback.
            try {
                AdminServer.requireTokenOffLoopback(config.adminAddress, config.adminToken, config.adminInsecure);
            } catch (IllegalStateException e) {
                failedToStart(() -> {
                    if (pool != null) pool.closeAll();
                    state.set(ServerState.STOPPED);
                });
                throw e;
            }
        }
        state.set(ServerState.INITIALIZING);
        // (What this host's own name is, before the first request: not for long, should its lookup hang.)
        OwnName.HOST.learn(1, TimeUnit.SECONDS);
        if (config.adminAddress != null) {
            // First, as Envoy does: it answers (INITIALIZING) while the proxy's listeners are bound.
            try {
                admin = AdminServer.start(this, config.adminAddress, config.adminToken);
            } catch (IOException e) {
                failedToStart(() -> {
                    if (pool != null) pool.closeAll();
                });
                throw new UncheckedIOException("unable to bind the admin listener " + config.adminAddress, e);
            }
            LOG.log(Level.INFO, "{0} admin listening on {1}", name, admin.address());
        }
        if (config.statsAddress != null) {
            try {
                statsListener = AdminServer.startStats(this, config.statsAddress, config.statsPaths);
            } catch (IOException e) {
                failedToStart(() -> {
                    stopAdmin();
                    state.set(ServerState.STOPPED);
                    if (pool != null) pool.closeAll();
                });
                throw new UncheckedIOException("unable to bind the stats listener " + config.statsAddress, e);
            }
            LOG.log(Level.INFO, "{0} stats listening on {1}", name, statsListener.address());
        }
        HttpProxyServer started;
        try {
            started = bind();
        } catch (RuntimeException e) {
            failedToStart(() -> {
                stopAdmin();
                state.set(ServerState.STOPPED);
                if (pool != null) pool.closeAll();
            });
            throw e;
        }
        try {
            // Before the proxy is ready and accepts: a relay is not ready without its tunnel port.
            startTunnel();
        } catch (RuntimeException | Error e) {
            failedToStart(this::abort);
            throw e;
        }
        try {
            // Before the proxy accepts (and after it binds, so that an answer that is the proxy itself is no member).
            if (clusterDns != null) clusterDns.start();
            if (live.jwt != null) live.jwt.start();
            // (After the first lookups: their members are checked too.)
            if (clusterHealth != null) clusterHealth.start();
            if (chainedProxyHealth != null) chainedProxyHealth.start();
            goLive();
        } catch (RuntimeException | Error e) {
            // (Nothing left half started: the listeners, and whatever accepts on them, are closed.)
            failedToStart(this::abort);
            throw e;
        }
        SecurityWarnings.log(this);
        return started;
    }

    /**
     * Undoes what a start that failed had started, with {@code stop}: an interrupt the thread had,
     * the failure's cause or not, is still its own after (stopping an admin listener, the JDK's
     * {@code HttpServer.stop}, would take it).
     */
    private static void failedToStart(Runnable stop) {
        boolean interrupted = Thread.interrupted();
        try {
            stop.run();
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    /**
     * How many ports an ephemeral bind ({@code withPort(0)}) tries for one free on both TCP and UDP,
     * as HTTP/3 needs: the system picks a free TCP port, and its number may be taken on UDP.
     */
    private static final int EPHEMERAL_BIND_ATTEMPTS = 16;

    private HttpProxyServer bind() {
        InetSocketAddress requested = config.address();
        exchangeDeadlines = new ExchangeDeadlines(name);
        // before the HTTP/3 listener, which accepts connections as soon as it is bound
        executor = Executors.newThreadPerTaskExecutor(Thread.ofVirtual().name(name + "-conn-", 0).factory());
        lifetimes = new ConnectionLifetimes(name);
        // (A failure here is undone by start, which stops what had started.)
        refuseSelf(config);
        for (int attempt = 1; ; attempt++) {
            try {
                serverSocket = newServerSocket("listener");
                serverSocket.setReuseAddress(true);
                socketBuffers.listener(serverSocket);
                serverSocket.bind(requested, 1024);
            } catch (IOException e) {
                Tls.closeQuietly(serverSocket);
                executor.shutdownNow();
                throw new UncheckedIOException("unable to bind " + requested, e);
            }
            boundAddress = new InetSocketAddress(serverSocket.getInetAddress(), serverSocket.getLocalPort());
            if (!http3) break;
            try {
                // The same port number on UDP, where clients told by Alt-Svc look for it.
                http3Listener = Http3Listener.start(this, boundAddress, http3Keys);
                break;
            } catch (IOException | RuntimeException e) {
                Tls.closeQuietly(serverSocket);
                if (requested.getPort() == 0 && attempt < EPHEMERAL_BIND_ATTEMPTS) {
                    continue; // any port was asked for: another, free on UDP too
                }
                executor.shutdownNow();
                throw new UncheckedIOException("unable to bind the HTTP/3 listener on UDP " + boundAddress,
                        e instanceof IOException io ? io : new IOException(e));
            }
        }
        stats.bound(boundAddress);
        stats.registerServer(this, config.httpCache, live.filtersSource);
        overload.registerStats(stats.registry);
        if (clusterDns != null && stats.enabled) clusterDns.register(stats.registry);
        if (clusterHealth != null && stats.enabled) clusterHealth.register(stats.registry);
        if (chainedProxyHealth != null && stats.enabled) chainedProxyHealth.show(stats.registry, List.of());
        if (live.routes != null && stats.enabled) live.routes.register(stats.registry);
        if (http3) {
            // (Not to clients that came through a load balancer, whose address the port is not at.)
            if (http3Options.altSvc() && reverseProxy != null && proxyProtocolMode != ProxyProtocolMode.REQUIRED) {
                // (A forward proxy's responses are its servers': their Alt-Svc is theirs to give.)
                http3AltSvc = "h3=\":" + boundAddress.getPort() + "\"; ma=" + http3Options.altSvcMaxAge().toSeconds();
            }
            LOG.log(Level.INFO, "{0} serving HTTP/3 on UDP {1}", name, http3Listener.localAddress());
        }
        if (connectUdpTemplate != null && http3Options.connectUdpInterceptQuic()) {
            // For the flows of every transport, HTTP/3's and the TCP listener's.
            masqueQuic = new MasqueQuic(this, transparentQuicKeys(mitmManager));
        }
        if (transparentQuicPort >= 0) {
            InetSocketAddress udp = new InetSocketAddress(boundAddress.getAddress(), transparentQuicPort);
            try {
                transparentQuicListener = TransparentQuicListener.start(this, udp, transparentQuicKeys);
            } catch (IOException | RuntimeException e) {
                Http3Listener h3 = http3Listener;
                if (h3 != null) h3.close();
                Tls.closeQuietly(serverSocket);
                executor.shutdownNow();
                throw new UncheckedIOException("unable to bind the transparent QUIC listener on UDP " + udp,
                        e instanceof IOException io ? io : new IOException(e));
            }
            LOG.log(Level.INFO, "{0} transparent QUIC on UDP {1}", name, transparentQuicListener.localAddress());
        }
        if (tracer != FlowTracer.NOOP) {
            // Closed last of the resources, once the exchanges have ended and been traced.
            closeOnStop.addLast(tracer);
            tracer.proxyStarted(this);
        }
        return this;
    }

    /** Counts a failure to accept, on whichever of the proxy's ports. */
    void acceptFailed() {
        stats.listener().acceptFailed.inc();
    }

    /** An unbound socket for the TCP listener {@code which}: the proxy's, or a relay's port. */
    ServerSocket newServerSocket(String which) throws IOException {
        return config.serverSocketsForTests != null ? config.serverSocketsForTests.apply(which) : new PlaceSocket.Port();
    }

    /** Accepts on the TCP listener and turns the state LIVE, once everything else has started. */
    private void goLive() {
        // A platform, non-daemon acceptor keeps the JVM alive while the proxy runs, like Netty's
        // event loops did; all per-connection work happens on (daemon) virtual threads.
        overload.onTimeoutsScaled(() -> {
            connections.forEach(ClientConnection::idleTimeoutScaled);
            if (looksForStalled.compareAndSet(false, true)) cutStalled();
        });
        overload.start();
        // (Its HTTP/3 listener takes connections from now on too: bound before, it held them. First,
        // so that a failure to start it comes before the TCP listener serves.)
        Http3Listener h3 = http3Listener;
        if (h3 != null) h3.startAccepting();
        acceptor = Thread.ofPlatform().name(name + "-acceptor").daemon(false).start(this::acceptLoop);
        state.compareAndSet(ServerState.INITIALIZING, ServerState.LIVE);
        LOG.log(Level.INFO, "{0} listening on {1}", name, boundAddress);
        limitLog.started(downstreamLimits.limits(), requestHeadBytes);
        socketMemory = config.socketMemoryForTests != null ? config.socketMemoryForTests : SocketMemory.ofProcess();
        if (config.fitMemoryLimit) limitLog.fits(socketMemory, fit, downstreamLimits.limits());
        adviseOnSockets();
    }

    /** What the process was under as it started. (For tests to change.) */
    volatile SocketMemory socketMemory;

    /** Says what is missing for the memory of sockets by the settings in use, if that was not said before. */
    private void adviseOnSockets() {
        SocketMemory memory = socketMemory;
        // (A reload before the start has ended is said with that.)
        if (memory == null) return;
        DefaultHttpProxyServerBootstrap config = live().config;
        // (With too little for any it was said already.)
        if (fit != null && !fit.enough()) return;
        limitLog.sockets(memory, memory.advice(maxHeap(), downstreamLimits.limits().files(), pairs(),
                config.globalDownstreamMaxConnections, socketBuffers, fit, config.agent == null, takesAgents(relay)),
                config.securityWarningsTold);
    }

    /** Whether agents connect here, on a port of theirs or the clients': they have places besides the clients'. */
    private static boolean takesAgents(org.microproxy.RelayOptions relay) {
        return relay != null && (relay.tunnelPort() >= 0 || relay.sameListener() || relay.invertingProxy() != null);
    }

    private void acceptLoop() {
        AcceptLoop.run(accepts, serverSocket, this::accepted);
    }

    private void accepted(Socket socket) {
        if (!overloadAdmits(socket.getRemoteSocketAddress())) {
            // stop_accepting_connections ended by the listener's closing, or reject_incoming_connections.
            Tls.closeQuietly(socket);
            return;
        }
        DownstreamConnectionLimits.Permit permit = acceptProxyProtocol
                ? downstreamLimits.admitAwaitingHeader(socket.getInetAddress(), addresses)
                : downstreamLimits.admit(socket.getInetAddress(), addresses);
        if (!permit.admitted()) {
            // Over a limit: closed before anything is read from it.
            overflowed(permit, socket.getRemoteSocketAddress());
            Tls.closeQuietly(socket);
            return;
        }
        ClientConnection connection = null;
        try {
            connection = new ClientConnection(this, socket);
            connection.admitted(permit);
            connections.add(connection);
            connection.judgePlaceAgain(); // (by settings that came between: a reload has looked before, or looks from now on)
            executor.execute(connection);
        } catch (RuntimeException | Error e) {
            if (connection != null) connections.remove(connection);
            permit.release();
            throw e;
        }
    }

    /**
     * The overload actions on a client connection an acceptor has just accepted: while {@code
     * stop_accepting_connections} is saturated the acceptor holds it, and accepts nothing more,
     * until the action clears; then, while {@code reject_incoming_connections} is saturated, it is
     * refused, before anything is read from it, and counted in {@code
     * downstream_cx_overload_reject}. Whether it may be served; if not, the caller closes it.
     */
    boolean overloadAdmits(Object client) {
        try {
            if (!overload.awaitAcceptingConnections(this::refusesNewConnections)) return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        if (overload.saturated(org.microproxy.OverloadAction.REJECT_INCOMING_CONNECTIONS)) {
            stats.listener().cxOverloadReject.inc();
            LOG.log(Level.DEBUG, "{0} refused a connection from {1}: reject_incoming_connections", name, client);
            return false;
        }
        return true;
    }

    /** Counts a connection refused by {@code permit}'s limit, which the caller closes. */
    void overflowed(DownstreamConnectionLimits.Permit permit, Object client) {
        ProxyStats.ListenerStats listener = stats.listener();
        DownstreamConnectionLimits.Refusal refusal = permit.refusal();
        (refusal.perClient() ? listener.cxOverflowPerClient : listener.cxOverflow).inc();
        LOG.log(Level.DEBUG, "{0} refused a connection from {1}: {2} client connections at once", name, client,
                refusal.perClient() ? "max_connections_per_client" : "global_downstream_max_connections");
        limitLog.refused(refusal, permit.limits());
    }

    /** Counts a request refused because the memory of the clients' connections is used up. */
    void requestOverflowed(DownstreamConnectionLimits.Permit permit) {
        stats.http.rqMemoryOverflow.inc();
        limitLog.refused(permit.refusal(), permit.limits());
    }

    /** Counts a request that got no connection to a server, as its client's or all clients' room for them is used up. */
    void serverFilesOverflowed(DownstreamConnectionLimits.Permit permit) {
        stats.http.rqServerFilesOverflow.inc();
        DownstreamConnectionLimits.Refusal refusal = permit.refusal();
        if (refusal != null) limitLog.refused(refusal, permit.limits());
    }

    /** Gives an agent's connection to one of a relay's ports a place, or closes it: false then. */
    boolean admitAgent(Socket socket) {
        DownstreamConnectionLimits.Permit permit = agentLimits.admit(socket.getInetAddress(), agentAddresses);
        if (permit.admitted()) {
            if (!PlaceSocket.give(socket, permit)) permit.release();
            return true;
        }
        overflowed(permit, socket.getRemoteSocketAddress());
        Tls.closeQuietly(socket);
        return false;
    }

    /**
     * A place among the agents' for the connection of one at {@code client} that has shown its credential on the
     * users' listener: it counts for no address, as {@link PlaceSocket#agent}. Null if there is none, which is counted.
     */
    DownstreamConnectionLimits.Permit agentPlace(InetSocketAddress client) {
        DownstreamConnectionLimits.Permit permit = agentLimits.admit(null, agentAddresses);
        if (permit.admitted()) return permit;
        overflowed(permit, client);
        return null;
    }

    /** Whether the overload manager's actions on connections turn a new flow of transparent QUIC away: its client asks again. */
    boolean overloadRefusesQuicFlow() {
        if (!overload.saturated(org.microproxy.OverloadAction.REJECT_INCOMING_CONNECTIONS)
                && !overload.saturated(org.microproxy.OverloadAction.STOP_ACCEPTING_CONNECTIONS)) return false;
        stats.listener().cxOverloadReject.inc();
        return true;
    }

    /**
     * As {@link #admitQuic}, for a client whose address is only what its first datagram says: nobody makes
     * room for it. Whether it has a place is the permit's to say, and nothing is counted yet.
     */
    DownstreamConnectionLimits.Permit admitUnprovenQuic(InetSocketAddress client) {
        DownstreamConnectionLimits.Permit permit = downstreamLimits.admitUnproven(client.getAddress(), addresses);
        if (permit.admitted() && !permit.take(permit.limits().multiplexedBytes())) permit.release();
        return permit;
    }

    /** A place, with the memory of one, for a QUIC connection from {@code client}; null if there is none, which is counted. */
    DownstreamConnectionLimits.Permit admitQuic(InetSocketAddress client) {
        DownstreamConnectionLimits.Permit permit = downstreamLimits.admit(client == null ? null : client.getAddress(), addresses);
        if (permit.admitted() && permit.takeForConnection(permit.limits().multiplexedBytes())) return permit;
        overflowed(permit, client);
        permit.release();
        return null;
    }

    /** What tells one client from another: its address, or its IPv6 {@code /64}; null for one that stands for many. */
    InetAddress clientKey(InetAddress client) {
        return client == null || agentAddresses.crowd().test(client) ? null : TunnelListener.key(client);
    }

    /** {@return what an exchange of {@code client}'s (null for an unknown one) on a connection with {@code floor} holds of bodies; never null} */
    HeldBytes.Share bodiesOf(InetAddress client, HeldBytes.Floor floor) {
        return clientKey(client) == null ? heldBytes.share(List.of(), () -> false, floor)
                : heldBytes.share(downstreamLimits.bodies(client), () -> downstreamLimits.knows(client), floor);
    }

    /** Whether {@code address} stands for many clients, so that no limit per client holds it (for tests). */
    boolean crowd(InetAddress address) {
        return addresses.crowd().test(address);
    }

    private static boolean among(ProxyProtocol.TrustedSources sources, InetAddress address) {
        return sources.trusts(new InetSocketAddress(address, 0));
    }

    /** The most file descriptors the process may have, or -1 where the JVM does not know. */
    private static long maxDescriptors() {
        return java.lang.management.ManagementFactory.getOperatingSystemMXBean()
                instanceof com.sun.management.UnixOperatingSystemMXBean os ? os.getMaxFileDescriptorCount() : -1;
    }

    /**
     * The most connections of clients, or to servers if those are more; 0 if either has no limit. A circuit breaker's is one
     * for each server, so that it is one for all only where a single server is known.
     */
    int pairs() {
        int clients = downstreamLimits.limits().global();
        LiveSettings now = live();
        org.microproxy.CircuitBreakers breakers = now.config.circuitBreakers;
        int servers = breakers.thresholds().maxConnections();
        boolean one = reverseProxy != null && now.routes == null && now.chainProxyManager == null && breakers.hosts().isEmpty();
        return clients <= 0 || !one || servers == org.microproxy.CircuitBreakers.UNLIMITED ? 0 : Math.max(clients, servers);
    }

    /** The JVM's maximum heap. {@link Runtime#maxMemory()} leaves out what the serial collector keeps empty. */
    static long maxHeap() {
        try {
            return Long.parseLong(java.lang.management.ManagementFactory.getPlatformMXBean(
                    com.sun.management.HotSpotDiagnosticMXBean.class).getVMOption("MaxHeapSize").getValue());
        } catch (RuntimeException | LinkageError e) {
            return Runtime.getRuntime().maxMemory(); // another JVM
        }
    }

    /** The size of a request head that a connection's place covers: what was allowed when the places were worked out. */
    long coveredHead() {
        return Math.min(requestHeadBytes, DownstreamConnectionLimits.Limits.ORDINARY_HEAD);
    }

    /** The largest request head a client may send, in whichever protocol. */
    static long requestHeadBytes(DefaultHttpProxyServerBootstrap b) {
        // (Limits sums and multiplies no figure so large that it could overflow.)
        long most = 0;
        for (int version = 1; version <= 3; version++) most = Math.max(most, requestHeadBytes(b, version));
        return most;
    }

    /** The largest request head a client of HTTP major version {@code version} may send. */
    static long requestHeadBytes(DefaultHttpProxyServerBootstrap b, int version) {
        long most = Math.max((long) b.maxHeaderSize + b.maxInitialLineLength,
                b.effectivePolicy(version).maxRequestHeadersKb().orElse(0) * 1024L);
        return version == 1 ? most : Math.max(most, version == 2 ? b.http2Options.maxHeaderListSize()
                : b.http3Options.maxFieldSectionSize());
    }

    /**
     * Serves {@code connection}, which the proxy opened itself (an agent's tunnel to its relay, see
     * {@link TunnelAgent}), as the acceptor serves a connection it accepted: among the open
     * connections, so draining and stopping reach it, and on the connection executor, so a graceful
     * stop waits for its streams.
     *
     * @return the connection's run, done once it has closed; null when the proxy takes no new
     *     connections (the caller closes it)
     */
    java.util.concurrent.Future<?> serveTunnel(ClientConnection connection) {
        if (refusesNewConnections()) return null;
        connections.add(connection);
        try {
            return executor.submit(connection);
        } catch (RuntimeException e) {
            connections.remove(connection);
            return null;
        }
    }

    /**
     * The settings in use that may change while the proxy runs. A request asks once, as it starts, and
     * keeps what it got to its end; what is not a request's asks when it needs one.
     */
    LiveSettings live() {
        return live;
    }

    /** The settings the calling thread's request goes by; those in use for a thread that serves none. */
    LiveSettings goingBy() {
        LiveSettings by = decisions.live();
        return by != null ? by : live;
    }

    /** What became of something that was {@link Held}: unjudged is ended too, as nobody said in time that it may go on. */
    enum Judged { GOES_ON, ENDED, UNJUDGED }

    /** What a request, a tunnel or a flow holds by the settings it was judged by: judged again when they change. */
    interface Held {
        /** Ends what {@code now} does not allow any more. Another thread's: it only closes. */
        Judged judgeAgain(LiveSettings now);

        /** Whether it is a group's, about which others are asked. */
        default boolean ofGroup() {
            return false;
        }

        /** Adds the address of a group's server that it is at, if it is at one, to {@code open}, with what ends it there, told why. */
        default void open(java.util.Map<GroupConnections.Place, List<java.util.function.Consumer<org.microproxy.DestinationPolicy.Reason>>> open) {}
    }

    /**
     * All that is held now. One is added before it is judged for the last time, and then looks whether
     * the settings have changed since ({@link ClientConnection}); a reload changes them and then looks through
     * these. Whichever comes first, one of the two sees the other.
     */
    final java.util.Set<Held> held = java.util.concurrent.ConcurrentHashMap.newKeySet();

    private final java.util.concurrent.locks.ReentrantLock reloading = new java.util.concurrent.locks.ReentrantLock();
    private volatile long version = 1;

    /** Reads the file of {@code --config} again; null without one. */
    volatile ConfigReloader configReloader;

    /** {@return what reads the file of {@code --config} again; null without one} */
    public ConfigReloader configReloader() {
        return configReloader;
    }

    /** What the last reload that was taken could not do or close, by name; none after one that did all. */
    private volatile List<String> notDone = List.of();

    List<String> notDone() {
        return notDone;
    }

    /** The number of the settings in use, from 1. */
    long version() {
        return version;
    }

    @Override
    public Reloaded reload(java.util.function.Consumer<HttpProxyServerBootstrap> change) {
        return reload(change, false);
    }

    /** Refuses a reload for a protection it would take away, which nobody asked for by this reload. */
    static final class WeakerException extends IllegalArgumentException {
        private static final long serialVersionUID = 1;
        /** The settings that do. */
        final transient List<String> settings;

        WeakerException(List<String> settings) {
            super("nothing was changed: these settings would take a protection away: " + String.join(", ", settings));
            this.settings = settings;
        }
    }

    /** Refuses a reload that has JWT providers, new or changed, whose keys could not be fetched: they would refuse everybody. */
    static final class NoKeysException extends IllegalStateException {
        private static final long serialVersionUID = 1;
        /** Their names. */
        final transient List<String> providers;

        NoKeysException(List<String> providers) {
            super("nothing was changed: the keys of these new or changed JWT providers could not be fetched: " + String.join(", ", providers));
            this.providers = providers;
        }
    }

    /** Refuses a reload for settings that change only with a restart. */
    static final class NeedsRestartException extends IllegalArgumentException {
        private static final long serialVersionUID = 1;

        NeedsRestartException(java.util.Set<String> settings) {
            super("nothing was changed: these settings change only with a restart: " + String.join(", ", settings));
        }
    }

    /** @param refuseWeaker whether one that takes a protection away is refused ({@link WeakerException}) */
    Reloaded reload(java.util.function.Consumer<HttpProxyServerBootstrap> change, boolean refuseWeaker) {
        // (Its change would be taken, and the older settings of the reload it is in written over it.)
        if (reloading.isHeldByCurrentThread()) {
            throw new IllegalStateException("a reload cannot begin within another, from its change or a filter that is told of it");
        }
        Reloaded done;
        List<Held> open = List.of();
        Runnable follow = null;
        LiveSettings now;
        reloading.lock();
        try {
            done = reloadAlone(change, refuseWeaker);
            now = live;
            // (What is open now goes by these settings, also if the next reload takes them back before that is done.)
            if (groupConnections != null) {
                open = heldOf(true);
                follow = groupConnections.reloaded(now);
            }
        } finally {
            reloading.unlock();
        }
        return groupConnections == null ? done : groupsFollow(done, now, open, follow);
    }

    /**
     * What was open for groups as a reload was done follows its settings {@code now}: requests, {@code open}, and connections, by
     * {@code follow}. The reload's result so far is {@code done}. With no lock held, as whoever knows the groups may take time to
     * answer: another reload does not wait for that.
     */
    private Reloaded groupsFollow(Reloaded done, LiveSettings now, List<Held> open, Runnable follow) {
        List<String> notDone = new java.util.ArrayList<>(done.notEnded());
        java.util.Map<Held, Judged> judged = judgeAgain(now, open);
        judged.forEach((h, j) -> {
            if (j == null) notDone.add(h.toString());
        });
        step("the connections of groups", notDone, follow);
        step("connections to servers of groups", notDone, () -> {
            java.util.Set<ServerConnection> theirs = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
            retireKept(c -> {
                if (c.judgedBy != null && c.judgedBy.group != null) theirs.add(c);
                return false;
            });
            GroupAnswers.together().run(() -> theirs.removeIf(c -> keeps(c, c.judgedBy.group.group())));
            if (!theirs.isEmpty()) retireKept(theirs::contains);
        });
        int unjudged = java.util.Collections.frequency(judged.values(), Judged.UNJUDGED);
        return new Reloaded(done.version(), done.weaker(), done.ended() + java.util.Collections.frequency(judged.values(), Judged.ENDED) + unjudged,
                done.unjudged() + unjudged, notDone, done.unhealthy());
    }

    private Reloaded reloadAlone(java.util.function.Consumer<HttpProxyServerBootstrap> change, boolean refuseWeaker) {
        if (isStopping()) throw new IllegalStateException("the proxy is stopping, or has stopped");
        LiveSettings before = live;
        DefaultHttpProxyServerBootstrap set = asItRuns();
        DefaultHttpProxyServerBootstrap changed = set.copy();
        change.accept(changed);
        // (Its maker may keep it, and change it again.)
        DefaultHttpProxyServerBootstrap next = changed.copy();
        GroupRules.check(next);
        java.util.Set<String> restart = LiveFields.needingRestart(before.config, next);
        if (!restart.isEmpty()) throw new NeedsRestartException(restart);
        checkTogether(next);
        checkKeepaliveBelowIdleTimeout(next.relay, next.idleConnectionTimeout, IllegalStateException::new);
        checkStickyCookies(next);
        checkSameUser(before.config, next);
        JwtAuthentication jwt = jwtOf(next, before.jwt);
        try {
            return reloadWith(before, set, new LiveSettings(next, new MirrorTargets(), jwt, before), refuseWeaker);
        } catch (RuntimeException e) {
            // (Unless it is in use by now.)
            if (live == before && jwt != null && jwt != before.jwt) jwt.abandon(before.jwt);
            throw e;
        }
    }

    /** What checks the tokens of {@code b}'s providers: {@code before}, if nothing about them is another; null for none. */
    private JwtAuthentication jwtOf(DefaultHttpProxyServerBootstrap b, JwtAuthentication before) {
        if (b.jwtProviders.isEmpty()) return null;
        JwtAuthentication made = new JwtAuthentication(b.jwtProviders, b.jwtBypassCorsPreflight, p -> {
            SSLContext trust = HealthProbes.jwksTrust(p);
            return () -> HealthProbes.body(this, p.remoteJwks().orElseThrow(), trust, JwtKeys.MAX_BYTES,
                    System.nanoTime() + JwksSource.TIMEOUT.toNanos());
        }, stats.jwt(), System::nanoTime, System::currentTimeMillis, before);
        return before != null && made.same(before) ? before : made;
    }

    private final AtomicBoolean keysMeasured = new AtomicBoolean();

    private void measureKeys(LiveSettings now) {
        if (now.jwt == null || !now.jwt.fetches() || !keysMeasured.compareAndSet(false, true)) return;
        stats.jwt().jwksAge(() -> {
            JwtAuthentication jwt = live.jwt;
            return jwt == null ? 0 : jwt.ageSeconds();
        });
    }

    private Reloaded reloadWith(LiveSettings before, DefaultHttpProxyServerBootstrap set, LiveSettings now, boolean refuseWeaker) {
        DefaultHttpProxyServerBootstrap next = now.config;
        // (All that asks objects of others comes before anything is changed: they may throw.)
        java.util.Set<String> logins = now.proxyAuthenticator == null ? java.util.Set.of()
                : new java.util.HashSet<>(now.proxyAuthenticator.credentials().keySet());
        List<SecurityWarnings.Warning> warned = SecurityWarnings.list(this);
        SecurityWarnings.Seen seenNow = seenAgain(next);
        List<SecurityWarnings.Warning> weaker = SecurityWarnings.list(this, next, seenNow);
        weaker.removeAll(warned);
        if (refuseWeaker && !weaker.isEmpty()) {
            throw new WeakerException(weaker.stream().map(SecurityWarnings.Warning::setting).distinct().toList());
        }
        if (now.jwt != null && now.jwt != before.jwt) {
            // (These fetches alone go by settings that are not in use: whoever is in use fetches by those that are.)
            List<String> without = now.jwt.startBeside(before.jwt, decisions.by(now));
            if (!without.isEmpty()) throw new NoKeysException(without);
        }
        ChainedProxyHealth.Prepared chained = chainedProxyHealth == null ? null : chainedProxyHealth.prepare(healthChecked(next));
        List<String> unhealthy = new java.util.ArrayList<>();
        ReadyClusters clusters = prepareClusters(before, now, unhealthy); // (nothing is changed yet if this throws)
        List<String> notDone = new java.util.ArrayList<>();
        ChainedProxyHealth.Changed checked;
        try {
            checked = use(now, set, chained);
        } catch (IllegalStateException e) {
            clusters.abandon().run();
            throw e;
        }
        long number = ++version;
        seen = seenNow;
        // From here on the settings are in use: whatever fails is said, and the rest goes on.
        // (What the last reload could not do is done with this one, whatever this one changes.)
        boolean again = !this.notDone.isEmpty();
        Reloaded done = null;
        try {
            done = forNobody(now).call(() -> {
                step("the clusters", notDone, clusters.use());
                step("the checks of chained proxies", notDone, () -> {
                    if (checked == null) return;
                    if (stats.enabled) chainedProxyHealth.show(stats.registry, checked.gone());
                    checked.log();
                });
                step("the circuit breakers", notDone, () -> {
                    if (again || !next.circuitBreakers.equals(before.config.circuitBreakers)) circuitBreakers.change(next.circuitBreakers);
                });
                // (More of them may be open now than there is memory for.)
                step("the advice on the memory of sockets", notDone, this::adviseOnSockets);
                for (String cluster : unhealthy) LOG.log(Level.WARNING, cluster);
                before.loginsAgain.replace();
                now.loginsAgain.begin();
                step("the keys of JWT providers", notDone, () -> {
                    measureKeys(now);
                    if (now.jwt == before.jwt) {
                        if (again && now.jwt != null) now.jwt.replace(null);
                        return;
                    }
                    if (now.jwt != null) now.jwt.replace(before.jwt);
                    else before.jwt.end();
                });
                step("the stats of the logins", notDone, () -> {
                    if (!logins.isEmpty()) stats.credentials.prime(logins);
                });
                SecurityWarnings.logWeaker(this, weaker);
                step("the clusters' addresses", notDone, () -> {
                    if (clusterDns != null && (again || now.destinations != before.destinations)) clusterDns.policyChanged();
                });
                step("the places of open connections", notDone, () -> {
                    if (again || !next.trustedProxies.equals(before.config.trustedProxies)) judgePlacesAgain();
                });
                tellFilters(before, now, notDone);
                java.util.Map<Held, Judged> judged = judgeAgain(now, heldOf(false));
                judged.forEach((h, j) -> {
                    if (j == null) notDone.add(h.toString());
                });
                step("connections to servers", notDone, this::retireKept);
                String unconfirmed = now.loginsAgain.unconfirmed();
                if (unconfirmed != null) LOG.log(Level.WARNING, unconfirmed);
                int unjudged = java.util.Collections.frequency(judged.values(), Judged.UNJUDGED);
                return new Reloaded(number, weaker.stream().map(SecurityWarnings.Warning::said).toList(),
                        java.util.Collections.frequency(judged.values(), Judged.ENDED) + unjudged, unjudged, notDone, unhealthy);
            });
            return done;
        } finally {
            // (Whatever ended it before its end: the settings are in use.)
            if (done == null) notDone.add("the rest of the reload, which an error ended");
            this.notDone = List.copyOf(notDone);
        }
    }

    /**
     * Has the places of all open connections judged anew. Each takes the lock of the limits for itself and for a moment, and
     * this holds none meanwhile. Busy ones go first, so that idle ones are what a client has too many of.
     */
    private void judgePlacesAgain() {
        java.util.Map<Boolean, List<ClientConnection>> byIdle = connections.stream()
                .collect(java.util.stream.Collectors.partitioningBy(ClientConnection::isIdle));
        for (boolean idle : new boolean[] {false, true}) {
            ServerConnection.forEachOnItsOwn(byIdle.get(idle), ClientConnection::judgePlaceAgain);
        }
    }

    private static void step(String what, List<String> notDone, Runnable step) {
        try {
            step.run();
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "a reload could not change all of " + what, e);
            notDone.add(what);
        }
    }

    /** Guards {@link #live} together with the timeouts and rates that can also be set one by one. */
    private final java.util.concurrent.locks.ReentrantLock settingsLock = new java.util.concurrent.locks.ReentrantLock();

    /** Puts {@code now} in use. What was set by itself since {@code was} was taken stays, unless {@code now} changes it. */
    private ChainedProxyHealth.Changed use(LiveSettings now, DefaultHttpProxyServerBootstrap was, ChainedProxyHealth.Prepared chained) {
        DefaultHttpProxyServerBootstrap next = now.config;
        settingsLock.lock();
        try {
            // (What stops the proxy asks this lock first, and then closes what is in use.)
            if (isStopping()) throw new IllegalStateException("nothing was changed: the proxy is stopping, or has stopped");
            // (Before the settings are seen: no check by those before counts for these.)
            ChainedProxyHealth.Changed checked = chained == null ? null : chainedProxyHealth.use(chained);
            live = now;
            if (!next.idleConnectionTimeout.equals(was.idleConnectionTimeout)) idleConnectionTimeout = next.idleConnectionTimeout;
            if (next.connectTimeoutMs != was.connectTimeoutMs) connectTimeoutMs = next.connectTimeoutMs;
            if (next.readThrottleBytesPerSecond != was.readThrottleBytesPerSecond) readLimiter.setRate(next.readThrottleBytesPerSecond);
            if (next.writeThrottleBytesPerSecond != was.writeThrottleBytesPerSecond) writeLimiter.setRate(next.writeThrottleBytesPerSecond);
            return checked;
        } finally {
            settingsLock.unlock();
        }
    }

    /** The settings the proxy runs with, all of one moment: those in use, with what was set by itself since. */
    private DefaultHttpProxyServerBootstrap asItRuns() {
        settingsLock.lock();
        try {
            DefaultHttpProxyServerBootstrap b = live.config.copy();
            b.idleConnectionTimeout = idleConnectionTimeout;
            b.connectTimeoutMs = connectTimeoutMs;
            b.withThrottling(readLimiter.rate(), writeLimiter.rate());
            return b;
        } finally {
            settingsLock.unlock();
        }
    }

    /** What {@code b}'s objects say by now: its files may hold another CA for clients' certificates. */
    private SecurityWarnings.Seen seenAgain(DefaultHttpProxyServerBootstrap b) {
        if (!(b.sslContextSource instanceof CertificateFiles)) return seen;
        try {
            return SecurityWarnings.Seen.of(b);
        } catch (RuntimeException e) {
            LOG.log(Level.DEBUG, "the certificate files could not be looked at again", e);
            return seen;
        }
    }

    /** The filters that could not be told of a reload ({@link #tellFilters}): told by the next one, whatever that changes. */
    private List<HttpFiltersSource> untold = List.of();

    /** Has the filters forget what they keep for users whose login is another now, or by other rules ({@link HttpFiltersSource#reloaded}). */
    private void tellFilters(LiveSettings before, LiveSettings now, List<String> failed) {
        ProxyAuthenticator was = before.proxyAuthenticator;
        ProxyAuthenticator is = now.proxyAuthenticator;
        java.util.function.Predicate<String> same = was == is ? user -> true
                : was instanceof org.microproxy.extras.BasicCredentials a && is instanceof org.microproxy.extras.BasicCredentials b
                        ? user -> a.sameLogin(b, user) : user -> false;
        List<HttpFiltersSource> sources = now.filtersSource instanceof HttpFiltersChain chain ? chain.sources()
                : List.of(now.filtersSource);
        boolean other = was != is || before.destinations != now.destinations;
        List<HttpFiltersSource> late = untold;
        // (Until each is told, whatever ends this.)
        List<HttpFiltersSource> missing = new java.util.ArrayList<>(other ? sources : late);
        untold = missing;
        for (HttpFiltersSource source : sources) {
            boolean missed = late.stream().anyMatch(u -> u == source);
            if (!missed && !other) continue;
            try {
                // (Who was taken away by the reload it missed is not known any more: nobody is the same.)
                source.reloaded(missed ? user -> false : same);
                missing.removeIf(m -> m == source);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, source.getClass().getName() + " could not be told of changed logins or destinations: it may keep"
                        + " what it had for them", e);
                failed.add("what " + source.getClass().getName() + " keeps for users");
            }
        }
    }

    /**
     * Whether {@code conn}, a connection to a server that is or was in use, may serve requests under the settings
     * in use now: asked as it is given back, too, since one that is in use as they change is not found idle.
     */
    boolean keeps(ServerConnection conn) {
        LiveSettings now = live;
        LiveSettings by = conn.judgedBy;
        // (Judged when it is taken: this is asked under locks, and a group's would have to be asked for.)
        if (by != null && by.group != null) return true;
        if (by == now || by == null) return true;
        // (What a chained proxy manager would answer now is not known: another one is another way.)
        boolean kept = conn.chainedProxy == null || by.chainProxyManager == now.chainProxyManager;
        // (What the operator's own servers are, the routes say; a client chose any other.)
        if (kept && conn.stillMember != null) kept = conn.stillMember.test(conn.hostAndPort);
        else if (kept) kept = keeps(now, conn.hostAndPort, conn.chainedProxy == null ? conn.remoteAddress : null, false);
        if (kept) conn.judgedBy = now;
        return kept;
    }

    /** As {@link #keeps(ServerConnection)}, of a connection of {@code group}'s, which goes by what that has now. */
    private boolean keeps(ServerConnection conn, org.microproxy.Group group) {
        LiveSettings now = groupConnections.now(group);
        if (now == null) return false;
        // (Though its own settings are the same, its address may be another group's by now.)
        boolean kept = (now.outbound() || now.routes.balancers().stream().anyMatch(b -> b.has(conn.hostAndPort)))
                && decisions.by(now).call(() -> destinations.notGroups(conn.hostAndPort, conn.remoteAddress, false)) == null;
        if (kept) conn.judgedBy = now;
        return kept;
    }

    /** As {@link #keeps(ServerConnection)}, of a shared HTTP/3 connection. */
    boolean keeps(Http3UpstreamConnection conn) {
        LiveSettings now = live;
        if (conn.judgedBy == now) return true;
        boolean kept = conn.routed != null ? clusterMember(conn.hostAndPort) : keeps(now, conn.hostAndPort, conn.remote, true);
        if (kept) conn.judgedBy = now;
        return kept;
    }

    /** {@return what has the calling thread go by {@code now} for no request, whichever it serves} */
    private ScopedState.Within forNobody(LiveSettings now) {
        return decisions.by(now).and(destinations::nobodys);
    }

    /**
     * Whether {@code now} allows a connection to {@code hostAndPort} at {@code remote} for anybody: whoever gives one back
     * may go by older settings, or may reach more than others.
     */
    boolean keeps(LiveSettings now, String hostAndPort, InetSocketAddress remote, boolean udp) {
        if (reverseProxy != null) return true;
        return decisions.by(now).call(() -> destinations.nobodys().call(() -> destinations.admits(hostAndPort, remote, false, udp)));
    }

    /** What is {@link #held} now of groups, or all else. */
    private List<Held> heldOf(boolean groups) {
        return held.stream().filter(h -> h.ofGroup() == groups).toList();
    }

    /** How long what is ended for a reload may take to close, past the time logins are waited for. */
    private static final long CLOSING_NANOS = TimeUnit.SECONDS.toNanos(5);

    /**
     * Has {@code all}, which are {@link #held}, judged by {@code now}, each on a thread of its own, so that none waits for another.
     * Returns what became of each, with null for one that could not be closed, or not in time.
     */
    private java.util.Map<Held, Judged> judgeAgain(LiveSettings now, List<Held> all) {
        java.util.Map<Held, Judged> done = new java.util.concurrent.ConcurrentHashMap<>();
        java.util.concurrent.CountDownLatch left = new java.util.concurrent.CountDownLatch(all.size());
        // (There may be many requests of few users.)
        ScopedState.Within together = GroupAnswers.together();
        for (Held h : all) {
            Thread.ofVirtual().name("microproxy-judge-again").start(() -> {
                try {
                    done.put(h, together.call(() -> h.judgeAgain(now)));
                } catch (RuntimeException e) {
                    LOG.log(Level.WARNING, "what the new settings do not allow could not be closed", e);
                } finally {
                    left.countDown();
                }
            });
        }
        try {
            if (!left.await(now.loginsAgain.withinNanos + CLOSING_NANOS, TimeUnit.NANOSECONDS)) {
                LOG.log(Level.WARNING, "{0} of what the new settings do not allow have not closed in time", left.getCount());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        java.util.Map<Held, Judged> became = new java.util.HashMap<>();
        for (Held h : all) became.put(h, done.get(h));
        return became;
    }

    /** Closes the idle connections to servers that the settings in use do not allow, wherever they are kept. */
    private void retireKept() {
        retireKept(c -> !keeps(c));
    }

    /** Closes the idle connections to servers that {@code leaves} holds for, which is asked under locks. */
    private void retireKept(java.util.function.Predicate<ServerConnection> leaves) {
        List<Runnable> closing = new java.util.ArrayList<>();
        if (pool != null) closing.add(pool.retiring(leaves));
        if (http2Origins != null) closing.add(http2Origins.retiring(leaves));
        if (http2Proxies != null) closing.add(http2Proxies.retiring(leaves));
        if (http3Origins != null) closing.add(http3Origins::retireLeft);
        for (ClientConnection c : connections) closing.add(c.leftClusters(leaves));
        ServerConnection.forEachOnItsOwn(closing, Runnable::run);
    }

    /** The policy of clients that speak HTTP major version {@code version} (1, 2 or 3). */
    EffectivePolicy policy(int version) {
        return live().policy(version);
    }

    /**
     * The limits request heads of clients that speak HTTP major version {@code version} (1, 2 or
     * 3) are held to: the size limit (HTTP/1's; {@code max_request_headers_kb} when set, unless
     * {@code withMaxHeaderSize} was) and {@code max_headers_count}.
     */
    HttpCodec.Limits limits(int version) {
        return live().limits(version);
    }

    /**
     * The largest HTTP/2 header list or HTTP/3 field section, as those protocols count it, that
     * clients that speak HTTP major version {@code version} may send when {@link
     * org.microproxy.Http2Options#maxHeaderListSize()} or {@link
     * org.microproxy.Http3Options#maxFieldSectionSize()} is left 0: {@code
     * max_request_headers_kb} when set, otherwise {@code withMaxHeaderSize} plus {@code
     * withMaxInitialLineLength}, the room an HTTP/1 request head has.
     */
    long requestFieldSectionSize(int version) {
        LiveSettings live = live();
        int kib = live.policy(version).maxRequestHeadersKb();
        return kib > 0 ? kib * 1024L : live.limits.maxHeadSize();
    }

    @Override
    public org.microproxy.ProtocolPolicy getProtocolPolicy(org.microproxy.http.HttpVersion clientVersion) {
        return policy(clientVersion.majorVersion()).policy();
    }

    /** A client connection has ended, for good: it no longer counts, against the connection limits either. */
    void unregister(ClientConnection connection) {
        connections.remove(connection);
        connection.releaseAdmission();
    }

    /** H3_EXCESSIVE_LOAD: the code a QUIC connection over the connection limits is closed with. */
    private static final long H3_EXCESSIVE_LOAD = 0x0107;

    /**
     * Serves a QUIC connection the HTTP/3 listener accepted, as a client connection of its own; the caller closes one it throws at.
     *
     * @param admitted the place it has had since its first datagram; null if it has none yet
     */
    void acceptHttp3(io.github.mahmoudimus.quic.QuicConnection quic, QuicAdmissions.Handshake handshake) {
        DownstreamConnectionLimits.Permit admitted = handshake == null ? null : handshake.permit();
        InetSocketAddress client = quic.remoteAddress();
        if (overload.saturated(org.microproxy.OverloadAction.REJECT_INCOMING_CONNECTIONS)) {
            // reject_incoming_connections: closed before any of its streams is read.
            stats.listener().cxOverloadReject.inc();
            LOG.log(Level.DEBUG, "{0} refused a connection from {1}: reject_incoming_connections", name, client);
            if (admitted != null) admitted.release();
            quic.close(H3_EXCESSIVE_LOAD, "overloaded");
            return;
        }
        DownstreamConnectionLimits.Permit permit = admitted != null ? admitted : admitQuic(client);
        if (permit == null) {
            // Over a limit: closed before any of its streams is read.
            quic.close(H3_EXCESSIVE_LOAD, "too many connections");
            return;
        }
        ClientConnection connection = null;
        try {
            connection = new ClientConnection(this, client);
            connection.admitted(permit);
            connections.add(connection);
            connection.judgePlaceAgain(); // (as in accepted)
            ClientConnection served = connection;
            executor.execute(() -> served.serveHttp3(quic, handshake == null || handshake.named() == null ? null : handshake.named().get()));
        } catch (RuntimeException | Error e) {
            if (connection != null) connections.remove(connection);
            permit.release();
            throw e;
        }
    }

    /**
     * Serves an intercepted QUIC connection of the transparent QUIC listener, with the client
     * connection that decided on it.
     */
    void acceptTransparentQuic(io.github.mahmoudimus.quic.QuicConnection quic, ClientConnection connection) {
        connections.add(connection);
        connection.judgePlaceAgain(); // (as in accepted)
        try {
            executor.execute(() -> connection.serveTransparentQuic(quic));
        } catch (RuntimeException | Error e) {
            // (The caller closes and ends the rest.)
            connections.remove(connection);
            throw e;
        }
    }

    /**
     * Serves a connection intercepted stream by stream (transparent QUIC, or QUIC inside a
     * CONNECT-UDP flow), with the client connection that decided on it and its server connection.
     */
    void acceptQuicStreams(io.github.mahmoudimus.quic.QuicConnection quic, ClientConnection connection,
            QuicSession.Upstream upstream, boolean masque) {
        connections.add(connection);
        connection.judgePlaceAgain(); // (as in accepted)
        try {
            executor.execute(() -> connection.serveQuicStreams(quic, upstream, masque));
        } catch (RuntimeException | Error e) {
            connections.remove(connection);
            throw e;
        }
    }

    /** What decides on the QUIC inside CONNECT-UDP flows, or null when such QUIC is relayed. */
    MasqueQuic masqueQuic() {
        return masqueQuic;
    }

    /** The transparent QUIC listener, or null without one (for tests). */
    TransparentQuicListener transparentQuicListener() {
        return transparentQuicListener;
    }

    @Override
    public InetSocketAddress getTransparentQuicAddress() {
        TransparentQuicListener listener = transparentQuicListener;
        return listener == null ? null : listener.localAddress();
    }

    /** {@return the HTTP/3 listener (for tests); null without one} */
    Http3Listener http3Listener() {
        return http3Listener;
    }

    /** Whether the HTTP/3 listener takes connections (for tests); false without one. */
    boolean http3Accepting() {
        Http3Listener listener = http3Listener;
        return listener != null && listener.accepting();
    }

    /** The UDP address of the HTTP/3 listener, or null without one. */
    InetSocketAddress http3Address() {
        Http3Listener listener = http3Listener;
        return listener == null ? null : listener.localAddress();
    }

    /** A number identifying {@code manager} among the MITM managers this server has used. */
    long mitmManagerId(MitmManager manager) {
        mitmManagerIdsLock.lock();
        try {
            return mitmManagerIds.computeIfAbsent(manager, m -> ++nextMitmManagerId);
        } finally {
            mitmManagerIdsLock.unlock();
        }
    }

    boolean isStopping() {
        return stopping.get();
    }

    /** Whether new connections are turned away: the listeners have stopped, or the proxy is stopping. */
    boolean refusesNewConnections() {
        return listenersStopped.get() || stopping.get();
    }

    /**
     * Whether the request starting now should drain its connection (Envoy's drain decision): always
     * while the health check fails; while draining, always with {@link DrainStrategy#IMMEDIATE}, and
     * with {@link DrainStrategy#GRADUAL} by a chance that grows from 0 to 1 over the drain time;
     * never otherwise.
     */
    boolean drainClose() {
        if (healthCheckFailed) return true;
        if (!drainStarted) return false;
        if (drainImmediate) return true;
        long elapsed = System.nanoTime() - drainStartNanos;
        return elapsed >= drainNanos || ThreadLocalRandom.current().nextLong(drainNanos) < elapsed;
    }

    /** The proxy's answer to a health check, or null to let a pass-through check go on to the server. */
    HttpResponse healthCheckResponse() {
        boolean healthy = !healthCheckFailed && state.get() == ServerState.LIVE;
        if (healthy && healthCheckPassThrough) return null;
        HttpResponse response = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1,
                healthy ? HttpResponseStatus.OK : HttpResponseStatus.SERVICE_UNAVAILABLE, null);
        if (!healthy) response.headers().set("x-envoy-immediate-health-check-fail", "true");
        return response;
    }

    @Override
    public ServerState state() {
        return state.get();
    }

    /** Turns the state to DRAINING, unless the proxy has stopped. */
    private void toDraining() {
        state.updateAndGet(s -> s == ServerState.STOPPED ? s : ServerState.DRAINING);
    }

    /** The listeners accepting connections: the TCP one, and the HTTP/3 and transparent QUIC ones on UDP. */
    int activeListeners() {
        return refusesNewConnections() ? 0 : listeners();
    }

    private int listeners() {
        return 1 + (http3Listener != null ? 1 : 0) + (transparentQuicListener != null ? 1 : 0);
    }

    @Override
    public void stopListeners() {
        if (stopping.get()) return;
        // Closed first: once the state says DRAINING, nothing is accepted any more.
        closeListeners();
        // Nor are new tunnels; the open ones are left alone, as the connections are.
        stopAcceptingTunnels();
        toDraining();
    }

    /**
     * Stops accepting: closes the TCP listener; the UDP ones refuse new QUIC connections from now
     * on, but stay open for the connections they carry.
     */
    private void closeListeners() {
        if (!listenersStopped.compareAndSet(false, true)) return;
        Tls.closeQuietly(serverSocket);
        // The socket is released only once the acceptor has left accept(): until then the kernel
        // still completes connections to it.
        Thread a = acceptor;
        if (a != null && a != Thread.currentThread()) {
            try {
                a.join(5000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        stats.listenerStopped.add(listeners());
        LOG.log(stopping.get() ? Level.DEBUG : Level.INFO, "{0} no longer accepts connections", name);
    }

    @Override
    public void drain(Duration drainTime) {
        Objects.requireNonNull(drainTime, "drainTime");
        if (stopping.get()) return;
        if (beginDrain(drainTime)) {
            endDrain();
        } else {
            awaitQuietly(drainDone);
        }
    }

    /**
     * Begins a drain on the calling thread, unless one has begun already or the proxy is stopping.
     * When it returns true the state says DRAINING and new requests are told to go elsewhere, and
     * the caller must see that {@link #endDrain} runs. The admin's graceful
     * {@code /drain_listeners} begins the drain before it answers, so that {@code /ready} fails
     * once the client has the answer, and leaves the drain time to a thread of its own.
     *
     * @return whether this call began the drain
     */
    boolean beginDrain(Duration drainTime) {
        Objects.requireNonNull(drainTime, "drainTime");
        if (stopping.get() || !drainBegun.compareAndSet(false, true)) return false;
        try {
            long nanos = drainTime.isNegative() ? 0 : saturatedNanos(drainTime);
            drainNanos = nanos;
            drainStartNanos = System.nanoTime();
            drainImmediate = drainStrategy == DrainStrategy.IMMEDIATE || nanos == 0;
            drainStarted = true;
            toDraining();
            // Agents are refused (relay), or told to go elsewhere (agent), from now on.
            stopTunnel(Duration.ofNanos(nanos));
            LOG.log(Level.INFO, "{0} draining for {1} ({2})", name, drainTime,
                    drainImmediate ? "immediate" : "gradual");
            // The connections open now; one accepted from here on is answered once, with
            // Connection: close (drainClose), rather than closed by this loop before its request.
            if (drainImmediate) List.copyOf(connections).forEach(ClientConnection::drain);
            return true;
        } catch (RuntimeException | Error e) {
            drainDone.countDown();
            throw e;
        }
    }

    /**
     * Ends the drain {@link #beginDrain} began: waits out the rest of the drain time, counted from
     * its beginning, then closes the listeners and every connection still open; at once if the
     * proxy starts stopping meanwhile.
     */
    void endDrain() {
        try {
            // The listeners keep accepting meanwhile: clients still on their way are served, and
            // told to go elsewhere.
            long left = drainNanos - (System.nanoTime() - drainStartNanos);
            if (stopBegun.await(Math.max(0, left), TimeUnit.NANOSECONDS)) return;
            closeListeners();
            closeCarriedTunnels();
            ClientConnection.closeAll(connections);
            stopTunnel(Duration.ZERO);
            LOG.log(Level.INFO, "{0} drained", name);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            drainDone.countDown();
        }
    }

    private static long saturatedNanos(Duration d) {
        try {
            return d.toNanos();
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Override
    public Duration getDrainTime() {
        return drainTime;
    }

    @Override
    public void setHealthCheckFailed(boolean failed) {
        if (healthCheckFailed != failed) {
            LOG.log(Level.INFO, "{0} health check {1}", name, failed ? "failed" : "restored");
        }
        healthCheckFailed = failed;
    }

    @Override
    public boolean isHealthCheckFailed() {
        return healthCheckFailed;
    }

    @Override
    public Duration getIdleConnectionTimeout() {
        return idleConnectionTimeout;
    }

    @Override
    public void setIdleConnectionTimeout(Duration idleConnectionTimeout) {
        Duration idle = idleConnectionTimeout == null ? Duration.ZERO : idleConnectionTimeout;
        // The check withRelay's options pass at startup (checkTunnels), kept while running.
        checkKeepaliveBelowIdleTimeout(config.relay, idle, IllegalArgumentException::new);
        settingsLock.lock();
        try {
            this.idleConnectionTimeout = idle;
        } finally {
            settingsLock.unlock();
        }
    }

    /**
     * Fails when a relay's keepalive interval is not below a positive idle timeout: idle tunnels
     * would close between pings.
     */
    private static <E extends RuntimeException> void checkKeepaliveBelowIdleTimeout(RelayOptions relay, Duration idle,
            java.util.function.Function<String, E> failure) {
        if (relay != null && idle.isPositive() && relay.keepaliveInterval().compareTo(idle) >= 0) {
            throw failure.apply("the relay's keepalive interval (" + relay.keepaliveInterval()
                    + ") must be below the idle timeout (" + idle + "), or idle tunnels close between pings");
        }
    }

    int idleTimeoutMillis() {
        Duration d = idleConnectionTimeout;
        return d == null || d.isZero() || d.isNegative() ? 0 : (int) Math.min(Integer.MAX_VALUE, d.toMillis());
    }

    /** Whether {@link #cutStalled} is run again and again, as it is while {@code reduce_timeouts} acts. */
    private final java.util.concurrent.atomic.AtomicBoolean looksForStalled = new java.util.concurrent.atomic.AtomicBoolean();

    /**
     * Ends the HTTP/1 connections whose clients have taken nothing of a response for the idle timeout: what they hold is needed.
     * (HTTP/2 and HTTP/3 clients are waited for no longer than that at any time.) Then again, for as long as that is so.
     */
    private void cutStalled() {
        int idle = idleTimeoutMillis();
        if (idle == 0 || !overload.timeoutsReduced() || state.get() == ServerState.STOPPED) {
            looksForStalled.set(false);
            // (It may have begun to act again before that was said.)
            if (idle > 0 && overload.timeoutsReduced() && state.get() != ServerState.STOPPED && looksForStalled.compareAndSet(false, true)) again(idle);
            return;
        }
        long now = System.nanoTime();
        long limit = TimeUnit.MILLISECONDS.toNanos(idle);
        connections.forEach(c -> c.cutIfStalled(now, limit));
        again(idle);
    }

    private void again(int idle) {
        UpstreamConnectionLimits.schedule(this::cutStalled, TimeUnit.MILLISECONDS.toNanos(Math.clamp(idle / 4, 10, 1000)));
    }

    /**
     * The idle connection timeout of client connections, in ms (0 for none), as the overload
     * manager's {@code reduce_timeouts} makes it now: read when a wait starts, so that a scale that
     * rises shortens the waits that start after it.
     */
    int clientIdleTimeoutMillis() {
        return overload.reduceMillis(org.microproxy.OverloadManager.Timer.IDLE_CONNECTION, idleTimeoutMillis());
    }

    /** The limits of QUIC's idle timeout on the open HTTP/3 connections, in ms, 0 for none; for tests. */
    java.util.List<Integer> http3IdleLimits() {
        return connections.stream().map(ClientConnection::http3IdleLimit).filter(java.util.Objects::nonNull).toList();
    }

    /** HTTP/1's {@code request_head_timeout} as {@code reduce_timeouts} makes it now (zero for none). */
    Duration requestHeadTimeout() {
        return overload.reduce(org.microproxy.OverloadManager.Timer.REQUEST_HEAD, policy(1).requestHeadTimeout());
    }

    /**
     * A client stream's idle timeout ({@code stream_idle_timeout}, or the idle connection timeout
     * when it is unset) of {@code nanos}, as {@code reduce_timeouts} makes it now; 0 or less (none)
     * stays as it is.
     */
    long streamIdleTimeoutNanos(long nanos) {
        return overload.reduceNanos(org.microproxy.OverloadManager.Timer.STREAM_IDLE, nanos);
    }

    @Override
    public int getConnectTimeout() {
        return connectTimeoutMs;
    }

    @Override
    public void setConnectTimeout(int connectTimeoutMs) {
        settingsLock.lock();
        try {
            this.connectTimeoutMs = connectTimeoutMs;
        } finally {
            settingsLock.unlock();
        }
    }

    @Override
    public HttpProxyServerBootstrap clone() {
        DefaultHttpProxyServerBootstrap copy = asItRuns(); // (what a reload took away stays away)
        int port = boundAddress.getPort();
        copy.withAddress(new InetSocketAddress(config.address().getAddress(), config.port == 0 ? 0 : port + 1));
        // The clone's connections count against this server's limits, unless it is given its own.
        copy.sharedDownstreamLimits = downstreamLimits;
        copy.sharedAgentLimits = agentLimits;
        copy.cloned = true;
        copy.clonedFit = fit;
        // An admin listener on a fixed port is this server's alone; one on any free port is cloned.
        if (config.adminAddress != null && config.adminAddress.getPort() != 0) copy.withAdmin(null);
        if (config.statsAddress != null && config.statsAddress.getPort() != 0) copy.withStatsListener(null);
        // So is a relay's tunnel port: the clone's agents connect on any free one.
        if (config.relay != null && config.relay.tunnelPort() > 0) {
            copy.withRelay(config.relay.toBuilder().tunnelPort(0).build());
        }
        if (config.relay != null && config.relay.invertingProxy() != null) {
            RelayOptions.Builder relay = (config.relay.tunnelPort() > 0 ? config.relay.toBuilder().tunnelPort(0)
                    : config.relay.toBuilder());
            copy.withRelay(relay.invertingProxy(config.relay.invertingProxy().toBuilder().port(0).build()).build());
        }
        return copy;
    }

    @Override
    public void stop() {
        shutdown(true);
    }

    @Override
    public void abort() {
        shutdown(false);
    }

    private final Deque<AutoCloseable> closeOnStop = new ConcurrentLinkedDeque<>();

    @Override
    public void closeOnStop(AutoCloseable resource) {
        closeOnStop.push(Objects.requireNonNull(resource));
    }

    /** Set by an {@link #abort()}: there is no drain, or the one under way ends. */
    private volatile boolean aborted;
    /** Counted down once the server has stopped. */
    private final CountDownLatch stopEnded = new CountDownLatch(1);
    /** How long a second stop waits for the first, beyond the rest of its drain. Replaceable by tests. */
    volatile long stopWaitNanos = TimeUnit.SECONDS.toNanos(15);
    /** When the drain of the stop under way ends, or ended ({@link System#nanoTime()}); 0 before it begins. */
    private volatile long drainEnds;

    private void shutdown(boolean graceful) {
        // Both a shutdown hook and the application may stop the server; only the first one runs, and
        // the other waits for it (the JVM ends once its shutdown hooks return).
        if (!graceful) aborted = true;
        boolean first;
        // (A reload takes its settings before this, and they are closed with the rest, or not at all.)
        settingsLock.lock();
        try {
            first = stopping.compareAndSet(false, true);
        } finally {
            settingsLock.unlock();
        }
        if (!first) {
            if (!calledByProxy()) awaitStopped(graceful);
            return;
        }
        try {
            close(graceful);
        } finally {
            if (groupConnections != null) groupConnections.stop();
            stopEnded.countDown();
            if (stopInterrupted) Thread.currentThread().interrupt();
        }
    }

    /**
     * Whether a thread of the proxy's calls {@link #stop} or {@link #abort}, from a hook say, or the
     * stop itself does: the stop may wait for that thread, which must not wait for the stop. It looks
     * for the proxy's code under that call, so a hook of another proxy in this JVM counts too, and
     * does not wait either.
     */
    private static boolean calledByProxy() {
        String self = DefaultHttpProxyServer.class.getName();
        String proxy = DefaultHttpProxyServer.class.getPackageName() + ".";
        return StackWalker.getInstance().walk(frames -> frames
                .dropWhile(f -> !(f.getClassName().equals(self) && STOPS.contains(f.getMethodName()))).skip(1)
                .anyMatch(f -> f.getClassName().startsWith(proxy)));
    }

    private static final Set<String> STOPS = Set.of("stop", "abort");

    /** Waits for the stop under way, as long as it may take: a hook it runs may never return. */
    private void awaitStopped(boolean graceful) {
        try {
            if (!stopEnded.await(stopTakes(graceful), TimeUnit.NANOSECONDS)) {
                LOG.log(Level.WARNING, "{0} has not stopped yet: waiting no longer for the stop under way", name);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** How long the stop under way may still take, in nanoseconds: the rest of its drain, if that may go on, and what follows. */
    long stopTakes(boolean graceful) {
        long ends = drainEnds;
        long drain = !graceful || aborted ? 0 : ends == 0 ? drainNanos() : Math.max(0, ends - System.nanoTime());
        return drain + stopWaitNanos;
    }

    /** The drain time, capped so that adding to it does not overflow. */
    private long drainNanos() {
        return Math.min(saturatedNanos(drainTime), Long.MAX_VALUE / 4);
    }

    /** What {@link #await} runs. */
    @FunctionalInterface
    private interface Wait {
        void run() throws InterruptedException;
    }

    /** Whether the thread that stops the server was interrupted. Only that thread uses it. */
    private boolean stopInterrupted;

    /**
     * Runs {@code wait}, unless the thread that stops the server has been interrupted: that ends its
     * waits, not the closing.
     */
    private void await(Wait wait) {
        takeInterrupt();
        if (stopInterrupted) return;
        try {
            wait.run();
        } catch (InterruptedException e) {
            stopInterrupted = true;
        }
        takeInterrupt();
    }

    /**
     * Notes an interrupt of the thread that stops the server, and clears it: pending, it could cut the
     * next closing steps' own writes and waits short. It is set again once the server has stopped. (One
     * that comes during those steps stays pending until the next call.)
     */
    private void takeInterrupt() {
        stopInterrupted |= Thread.interrupted();
    }

    private void close(boolean graceful) {
        takeInterrupt();
        closeListeners();
        takeInterrupt();
        if (clusterDns != null) clusterDns.close();
        if (live.jwt != null) live.jwt.close();
        if (clusterHealth != null) clusterHealth.close();
        if (chainedProxyHealth != null) {
            chainedProxyHealth.close();
            // (A clone's stats that go on are its own.)
            if (stats.enabled) for (ChainedProxyHealth.Checked c : chainedProxyHealth.proxies()) c.unregister(stats.registry, true);
        }
        if (outlierDetector != null) outlierDetector.checks.close();
        toDraining();
        // A drain in progress ends here: this takes over.
        stopBegun.countDown();
        LOG.log(Level.INFO, "{0} stopping ({1})", name, graceful ? "graceful" : "abort");
        if (!graceful) closeCarriedTunnels();
        // Idle connections close now; busy ones finish what they are doing (HTTP/2 ones are
        // sent GOAWAY and finish their open streams), for up to the drain time.
        if (graceful) ClientConnection.stopAll(connections);
        else ClientConnection.closeAll(connections);
        // The tunnels finish their streams in the same drain time, or close now.
        stopTunnel(graceful ? drainTime : Duration.ZERO);
        executor.shutdown();
        try {
            drainEnds = (System.nanoTime() + (graceful ? drainNanos() : 0)) | 1;
            await(() -> {
                if (graceful && !awaitConnections(drainNanos())) {
                    LOG.log(Level.WARNING, "connections still open after {0}; closing", drainTime);
                }
            });
            drainEnds = System.nanoTime() | 1;
            closeCarriedTunnels();
            ClientConnection.closeAll(connections);
            stopTunnel(Duration.ZERO);
            lifetimes.close();
            Http3Listener listener = http3Listener;
            if (listener != null) listener.close();
            TransparentQuicListener quicListener = transparentQuicListener;
            if (quicListener != null) quicListener.close();
            MasqueQuic masque = masqueQuic;
            if (masque != null) masque.close();
            if (http2Origins != null) http2Origins.closeAll();
            if (http2Proxies != null) http2Proxies.closeAll();
            if (http3Origins != null) http3Origins.closeAll();
            if (pool != null) pool.closeAll();
            executor.shutdownNow();
            exchangeDeadlines.close();
            lookups.close();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            await(() -> executor.awaitTermination(5, TimeUnit.SECONDS));
            // (After the client connections' threads, which make such connections. One of these may close
            // a connection that closeAll found closing, and tells the trackers of the end of each.)
            await(() -> {
                if (http2Origins != null) http2Origins.closing.await(deadline);
                if (http2Proxies != null) http2Proxies.closing.await(deadline);
            });
            // None when the proxy stopped before it went LIVE (its tunnels failed to start).
            Thread a = acceptor;
            if (a != null) await(() -> a.join(5000));
        } finally {
            stopped();
        }
    }

    /** The end of a {@link #shutdown}, however its waits ended. */
    private void stopped() {
        overload.stop();
        decisions.close();
        AutoCloseable resource;
        while ((resource = closeOnStop.poll()) != null) {
            takeInterrupt();
            try {
                resource.close();
            } catch (InterruptedException e) {
                stopInterrupted = true;
                LOG.log(Level.WARNING, "closing " + resource + " was interrupted", e);
            } catch (Exception e) {
                LOG.log(Level.WARNING, "closing " + resource + " failed", e);
            }
        }
        state.set(ServerState.STOPPED);
        // Last: it reports the drain until the end.
        stopAdmin();
    }

    private void stopAdmin() {
        AdminServer a = admin;
        admin = null;
        if (a != null) a.stop();
        AdminServer s = statsListener;
        statsListener = null;
        if (s != null) s.stop();
    }

    /**
     * Resolves the target of a request mirror's copy as every connection to a server is, and
     * judges the very address that is connected to: the mirror's own target is configured, any
     * other (a filter's or script's choice) is judged by the whole policy.
     */
    private InetSocketAddress resolveMirrorTarget(String host, int port) throws IOException {
        // (The mirror's own configured target is the operator's; a target a filter or script chose is judged.)
        ScopedState.Within own = mirrorTarget != null && mirrorTarget.port() == port
                && mirrorTarget.host().equalsIgnoreCase(host) ? destinations.operator(host, port) : ScopedState.Within.HERE;
        return own.call(() -> destinations.verifyConnect(serverResolver.resolve(host, port), host));
    }

    /** The names a relay warned of, as shown: no more than {@link #MOST_UNSENT} in all. */
    private final java.util.Set<String> unsentUsers = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private static final int MOST_UNSENT = 64;

    /** The name {@code user}, which a login or a filter gave, cannot be sent as a header: says so once for each. */
    void userNotSent(String user) {
        if (unsentUsers.size() >= MOST_UNSENT) return;
        StringBuilder shown = new StringBuilder();
        for (int i = 0; i < user.length() && shown.length() < 64; i++) {
            char c = user.charAt(i);
            if (c < ' ' || c > '~' || c == '"' || c == '\\') shown.append(String.format("\\u%04x", (int) c));
            else shown.append(c);
        }
        if (unsentUsers.add(shown.toString())) {
            LOG.log(Level.WARNING, name + " does not send the user name \"" + shown + "\" to the backend: it has control characters, or"
                    + " spaces at its ends. The backend sees requests without a user. This is said once for a name");
        }
    }

    /** Resolves what copies go to, on their threads: for the client whose request is copied. */
    private final class MirrorTargets implements org.microproxy.extras.RequestMirror.TargetResolver, Withheld {
        @Override
        public boolean withheld(String name) {
            for (String stripped : goingBy().strippedRequestHeaders) {
                if (stripped.equalsIgnoreCase(name)) return true;
            }
            return false;
        }

        @Override
        public InetSocketAddress resolve(String host, int port) throws IOException {
            return resolveMirrorTarget(host, port);
        }

        @Override
        public org.microproxy.extras.RequestMirror.TargetResolver forThisRequest() {
            TimedLookups.Asker client = lookups.client();
            return (host, port) -> lookups.onBehalfOf(client).call(() -> resolveMirrorTarget(host, port));
        }
    }

    /** The proxies that {@code b} has checked: those it lists, and those of its {@link org.microproxy.UpstreamProxyManager}. */
    private static List<ChainedProxy> healthChecked(DefaultHttpProxyServerBootstrap b) {
        List<ChainedProxy> listed = new java.util.ArrayList<>(b.healthCheckedProxies);
        if (b.chainProxyManager instanceof org.microproxy.UpstreamProxyManager own) listed.addAll(own.proxies());
        return listed;
    }

    private ChainedProxyHealth chainedProxyHealth(org.microproxy.ChainedProxyHealthCheck check, DefaultHttpProxyServerBootstrap b) {
        for (String target : check.targets()) {
            org.microproxy.ReverseProxyMode to = org.microproxy.ReverseProxyMode.parse("http://" + target);
            java.net.InetAddress literal = org.microproxy.DestinationPolicy.parseLiteral(to.host());
            // (Each check would be refused, and every proxy look unhealthy.)
            if (literal != null && !b.destinationPolicy.checkConfigured(literal).allowed()) {
                throw new IllegalArgumentException("a chained proxy health check's target is an address of instance metadata: " + target);
            }
            destinations.operatorConfigured(to.host(), to.port());
        }
        return new ChainedProxyHealth(check, healthChecked(b),
                (proxy, target, deadline) -> HealthProbes.tunnel(this, proxy, target, deadline),
                key -> {
                    if (outlierDetector != null) outlierDetector.unejectKey(key);
                });
    }

    /** The request mirror's configured target, or null. */
    private HostAndPort mirrorTarget;

    /**
     * Resolves a chained proxy's own address: through the proxy's resolver, and the address
     * connected to is judged, so that the proxy itself is never one. The proxies of an {@link
     * org.microproxy.UpstreamProxyManager} (the command line's, the environment's, the
     * bootstrap's) are the operator's configuration and are allowed as configured; those any other
     * {@link ChainedProxyManager} or script chooses are judged by the whole policy, which an
     * operator opens for the proxy's address with an allowance.
     */
    HappyEyeballs.Addresses resolveChainedProxy(InetSocketAddress configured) throws IOException {
        return forChainedProxy(configured, host -> {
            HappyEyeballs.Addresses found = configured.isUnresolved() ? resolve(host, configured.getPort())
                    : HappyEyeballs.Addresses.given(destinations.checkConnect(configured, host));
            destinations.verifyConnect(found.first(), host);
            return found;
        });
    }

    /** Judges another address of the chained proxy {@code configured} than the first, as {@link #resolveChainedProxy} did that. */
    void judgeChainedProxy(InetSocketAddress configured, InetSocketAddress address) throws DestinationDeniedException {
        try {
            forChainedProxy(configured, host -> destinations.verifyConnect(destinations.checkConnect(address, host), host));
        } catch (DestinationDeniedException e) {
            throw e;
        } catch (IOException e) {
            throw new IllegalStateException(e); // (Judging looks nothing up.)
        }
    }

    /**
     * What the proxy may connect to for {@code host}: all its addresses, of which the first is judged,
     * or with {@linkplain HttpProxyServerBootstrap#withHappyEyeballs Happy Eyeballs} off that one.
     */
    HappyEyeballs.Addresses resolve(String host, int port) throws java.net.UnknownHostException {
        LiveSettings by = decisions.live();
        org.microproxy.Group group = by == null || by.group == null ? null : by.group.group();
        return happyEyeballs.enabled() ? HappyEyeballs.Addresses.of(group, host, port, serverResolver.resolveAll(host, port))
                : HappyEyeballs.Addresses.given(serverResolver.resolve(host, port));
    }

    /** Something done with a host name. */
    @FunctionalInterface
    private interface OfHost<T> {
        T apply(String host) throws IOException;
    }

    /** Runs {@code step} with the host of the chained proxy {@code configured}, as its address is judged. */
    private <T> T forChainedProxy(InetSocketAddress configured, OfHost<T> step) throws IOException {
        String host = configured.getHostString();
        int port = configured.getPort();
        // (The proxies of an UpstreamProxyManager are the operator's: exempt here only, whenever they are first used.)
        boolean own = live().chainProxyManager instanceof org.microproxy.UpstreamProxyManager;
        if (own) destinations.operatorConfigured(host, port); // (known, not yet exempt: only what is run as the operator's below is)
        try {
            return (own ? destinations.operator(host, port) : ScopedState.Within.HERE)
                    .and(destinations::chainedProxyHop).call(() -> step.apply(host));
        } catch (DestinationDeniedException e) {
            // (The proxy's address is the manager's or script's choice, not a name the client asked for.)
            throw new DestinationDeniedException(e.verdict(), e.getMessage(), false);
        }
    }

    /** Where this proxy listens on TCP: the listener, the admin and the stats listener. Judged by {@link DestinationGuard}. */
    private List<InetSocketAddress> ownTcpAddresses() {
        List<InetSocketAddress> mine = new java.util.ArrayList<>();
        if (boundAddress != null) mine.add(boundAddress);
        if (tunnel instanceof TunnelListener listener && listener.address() != null) mine.add(listener.address());
        InetSocketAddress adminAddress = getAdminAddress();
        if (adminAddress != null) mine.add(adminAddress);
        InetSocketAddress stats = getStatsListenerAddress();
        if (stats != null) mine.add(stats);
        return mine;
    }

    /** Where this proxy listens on UDP: HTTP/3 and transparent QUIC. */
    private List<InetSocketAddress> ownUdpAddresses() {
        List<InetSocketAddress> mine = new java.util.ArrayList<>();
        InetSocketAddress h3 = http3Address();
        if (h3 != null) mine.add(h3);
        InetSocketAddress quic = getTransparentQuicAddress();
        if (quic != null) mine.add(quic);
        return mine;
    }

    @Override
    public InetSocketAddress getStatsListenerAddress() {
        AdminServer s = statsListener;
        return s == null ? null : s.address();
    }

    /** Whether the embedder's {@linkplain HttpProxyServerBootstrap#withReadinessCheck readiness check} passes (or there is none). */
    boolean readinessCheckPasses() {
        java.util.function.BooleanSupplier check = config.readinessCheck;
        if (check == null) return true;
        try {
            return check.getAsBoolean();
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "the readiness check failed", e);
            return false;
        }
    }

    /**
     * Whether the TCP listener still accepts: bound and open, with its acceptor thread running. The
     * kernel completes connections into the backlog on its own, so a connection to the listener
     * would not show a dead acceptor; this does, and opens no connection (none is counted in the stats).
     */
    boolean accepting() {
        Thread a = acceptor;
        ServerSocket s = serverSocket;
        return a != null && a.isAlive() && s != null && s.isBound() && !s.isClosed();
    }

    /** Whether every port that serves clients or agents accepts: what {@code /ready} asks of a proxy that is LIVE. */
    boolean acceptsEverywhere() {
        if (!accepting() || accepts.failing()) return false;
        Http3Listener h3 = http3Listener;
        if (h3 != null && !h3.acceptWorks()) return false;
        TransparentQuicListener quic = transparentQuicListener;
        if (quic != null && !quic.acceptWorks()) return false;
        return !(tunnel instanceof TunnelListener tunnels) || tunnels.portsAccept();
    }

    /** Whether the TCP listener's last accept worked. */
    boolean acceptWorks() {
        return !accepts.failing();
    }

    @Override
    public InetSocketAddress getAdminAddress() {
        AdminServer a = admin;
        return a == null ? null : a.address();
    }

    /** The TCP listener's address, the HTTP/3 one's and the transparent QUIC one's (null when absent). */
    InetSocketAddress[] listenerAddresses() {
        return new InetSocketAddress[] {boundAddress, http3Address(), getTransparentQuicAddress()};
    }

    /** {@return how many client connections are open} */
    int openConnections() {
        return connections.size();
    }

    @Override
    public InetSocketAddress getListenAddress() {
        return boundAddress;
    }

    @Override
    public void setThrottle(long readThrottleBytesPerSecond, long writeThrottleBytesPerSecond) {
        settingsLock.lock();
        try {
            readLimiter.setRate(readThrottleBytesPerSecond);
            writeLimiter.setRate(writeThrottleBytesPerSecond);
        } finally {
            settingsLock.unlock();
        }
    }

    @Override
    public PoolMetrics getServerConnectionPoolMetrics() {
        return pool == null ? null : pool.metrics();
    }

    @Override
    public org.microproxy.stats.StatsRegistry getStats() {
        return stats.registry;
    }

    /** {@return number of open client connections (for tests and monitoring)} */
    public int getOpenConnectionCount() {
        return connections.size();
    }

    static InetAddress loopback() {
        return InetAddress.getLoopbackAddress();
    }

    /** The cluster stats name of the upstream through {@code proxy} (null for none) to {@code hostAndPort}. */
    private String clusterName(org.microproxy.ChainedProxy proxy, String hostAndPort) {
        return stats.cluster(proxy, hostAndPort).name;
    }

    /** The {@code outlier_detection.*} stats of that upstream's cluster. */
    private OutlierDetector.Counters outlierStats(org.microproxy.ChainedProxy proxy, String hostAndPort) {
        return stats.cluster(proxy, hostAndPort).outlier;
    }

    /**
     * Checks that each cluster with circuit breakers of its own ({@link
     * org.microproxy.CircuitBreakers#forCluster}) is one of the routes' clusters: thresholds for
     * another would never apply.
     *
     * @throws IllegalArgumentException if one names no cluster of the routes, or there are none
     */
    static void checkClusterBreakers(org.microproxy.CircuitBreakers breakers, org.microproxy.ReverseRoutes routes) {
        List<String> names = routes == null ? List.of()
                : routes.clusters().stream().map(org.microproxy.UpstreamCluster::name).toList();
        for (String name : breakers.clusters().keySet()) {
            String where = " (forCluster, --circuit-breakers-for-cluster, circuit_breakers_cluster." + name + ")";
            if (names.stream().noneMatch(n -> n.equalsIgnoreCase(name))) {
                throw new IllegalArgumentException("circuit breakers for the cluster " + name + where + ": "
                        + (routes == null ? "there are no routes (withReverseRoutes, --reverse-route)"
                                : "no route sends to a cluster of that name (there are: " + String.join(", ", names) + ")"));
            }
        }
    }
}

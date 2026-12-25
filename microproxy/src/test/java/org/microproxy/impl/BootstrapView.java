package org.microproxy.impl;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import org.microproxy.ActivityTracker;
import org.microproxy.ChainedProxyManager;
import org.microproxy.HostResolver;
import org.microproxy.HttpFiltersSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MitmManager;
import org.microproxy.ReverseProxyMode;
import org.microproxy.ServerConnectionPoolType;
import org.microproxy.cache.HttpCache;

/**
 * A read-only snapshot of a {@link DefaultHttpProxyServerBootstrap}'s settings, so tests outside
 * this package (such as the launcher's) can check what a command line or properties file
 * configured without starting a server.
 */
public record BootstrapView(
        String name,
        InetSocketAddress address,
        boolean allowLocalOnly,
        boolean transparent,
        Duration idleConnectionTimeout,
        int connectTimeoutMs,
        String proxyAlias,
        long readThrottle,
        long writeThrottle,
        boolean acceptProxyProtocol,
        boolean sendProxyProtocol,
        boolean authenticateSslClients,
        ChainedProxyManager chainProxyManager,
        MitmManager mitmManager,
        HttpFiltersSource filtersSource,
        HttpCache httpCache,
        HostResolver serverResolver,
        List<ActivityTracker> activityTrackers,
        boolean sharedServerConnectionPool,
        ServerConnectionPoolType poolType,
        int maxConnectionsPerHost,
        int maxConnections,
        Duration poolIdleTimeout,
        boolean poolSharedMitmConnections,
        boolean poolPerRequestInMitm,
        int maxInitialLineLength,
        int maxHeaderSize,
        int maxChunkSize,
        InetSocketAddress networkInterface,
        boolean allowRequestToOriginServer) {
    /** The routes of {@code bootstrap} ({@code withReverseRoutes}); null for none. */
    public static org.microproxy.ReverseRoutes reverseRoutes(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).reverseRoutes;
    }


    /** The settings of a server of {@code bootstrap}'s that weaken a protection ({@link SecurityWarnings}), which is not started. */
    public static List<String> securityWarnings(HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        return SecurityWarnings.of(b, SecurityWarnings.Seen.of(b)).stream()
                .map(SecurityWarnings.Warning::setting).toList();
    }

    public static BootstrapView of(HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        return new BootstrapView(b.name, b.address(), b.allowLocalOnly, b.transparent, b.idleConnectionTimeout,
                b.connectTimeoutMs, b.proxyAlias, b.readThrottleBytesPerSecond, b.writeThrottleBytesPerSecond,
                b.proxyProtocolMode != org.microproxy.ProxyProtocolMode.OFF, b.sendProxyProtocol, b.authenticateSslClients, b.chainProxyManager,
                b.mitmManager, b.filtersSource, b.httpCache, b.serverResolver, List.copyOf(b.activityTrackers),
                b.sharedServerConnectionPool, b.serverConnectionPoolType, b.maxConnectionsPerHost, b.maxConnections,
                b.poolIdleTimeout, b.poolSharedMitmConnections, b.poolPerRequestInMitm, b.maxInitialLineLength,
                b.maxHeaderSize, b.maxChunkSize, b.localAddress, b.allowRequestToOriginServer);
    }

    /**
     * The client connection limits: {@code withGlobalDownstreamMaxConnections}, then {@code
     * withMaxConnectionsPerClient} (zero: no limit).
     */
    public static List<Integer> downstreamConnectionLimits(HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        return List.of(b.globalDownstreamMaxConnections, b.maxConnectionsPerClient);
    }

    /** The socket buffer sizes: upstream receive, upstream send, client receive, client send (zero: unset). */
    public static List<Integer> socketBuffers(HttpProxyServerBootstrap bootstrap) {
        SocketBuffers b = ((DefaultHttpProxyServerBootstrap) bootstrap).socketBuffers;
        return List.of(b.upstreamReceive(), b.upstreamSend(), b.clientReceive(), b.clientSend());
    }

    /** Whether the listener serves SOCKS clients only ({@code withSocksServer}, {@code socks5} mode). */
    public static boolean socksServer(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).socksServer;
    }

    /** Whether client connections start with a PROXY header ({@code withAcceptProxyProtocol}). */
    public static org.microproxy.ProxyProtocolMode proxyProtocolMode(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).proxyProtocolMode;
    }

    /** The peers whose PROXY headers count ({@code withProxyProtocolTrustedSources}); empty for all. */
    public static List<String> proxyProtocolTrustedSources(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).proxyProtocolTrustedSources.entries();
    }

    /** The hops whose forwarding headers name the client ({@code withTrustedProxies}); empty for none. */
    public static List<String> trustedProxies(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).trustedProxies.entries();
    }

    /** The header the trusted hops write ({@code withTrustedProxyHeader}). */
    public static String trustedProxyHeader(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).trustedProxyHeader.text();
    }

    /** The proxy authenticator ({@code withProxyAuthenticator}), or null. */
    public static org.microproxy.ProxyAuthenticator proxyAuthenticator(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).proxyAuthenticator;
    }

    /** Whether requests with both Transfer-Encoding and Content-Length are accepted ({@code withAllowChunkedLength}). */
    public static boolean allowChunkedLength(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).allowChunkedLength;
    }

    /** Whether the listener serves SOCKS clients besides HTTP ones ({@code withSocksDetection}). */
    public static boolean socksDetection(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).socksDetection;
    }

    /** Whether HTTP/2 to clients is in effect ({@code withHttp2}, on by default with the codec). */
    public static boolean http2(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).offersHttp2();
    }

    /** HTTP/2 to clients as configured ({@code withHttp2}): null when left at the default. */
    public static Boolean http2Setting(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).http2;
    }

    /** Whether a reverse proxy serves HTTP/3 ({@code withHttp3}). */
    public static boolean http3(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).http3;
    }

    /** Whether CONNECT-UDP is served on the TCP listener without HTTP/3 too ({@code withConnectUdp}). */
    public static boolean connectUdp(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).connectUdp;
    }

    /** Whether HTTP/3 to servers is enabled ({@code withHttp3Upstream}). */
    public static boolean http3Upstream(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).http3Upstream;
    }

    /** The servers reached over HTTP/3 without Alt-Svc ({@code withHttp3UpstreamHosts}). */
    public static java.util.List<String> http3UpstreamHosts(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).http3UpstreamHosts;
    }

    /** The TLS listener's source ({@code withSslContextSource}), or null. */
    public static org.microproxy.SslContextSource sslContextSource(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).sslContextSource;
    }

    /** Whether HTTP/2 to servers is in effect ({@code withHttp2Upstream}, on by default with the codec). */
    public static boolean http2Upstream(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).offersHttp2Upstream();
    }

    /** HTTP/2 to servers as configured ({@code withHttp2Upstream}): null when left at the default. */
    public static Boolean http2UpstreamSetting(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).http2Upstream;
    }

    /** Whether h2c with prior knowledge is enabled ({@code withHttp2Cleartext}). */
    public static boolean http2Cleartext(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).http2Cleartext;
    }

    /** Whether the plain listener serves h2c alone ({@code withHttp2CleartextOnly}). */
    public static boolean http2CleartextOnly(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).http2CleartextOnly;
    }

    /** The headers removed from requests sent upstream, as configured. */
    public static List<String> strippedRequestHeaders(HttpProxyServerBootstrap bootstrap) {
        return List.copyOf(((DefaultHttpProxyServerBootstrap) bootstrap).strippedRequestHeaders.values());
    }

    /** The TLS versions every TLS socket starts with, as configured; empty for the contexts' defaults. */
    public static List<String> tlsProtocols(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).tlsProtocols;
    }

    /** Whether HTTP/3 alternatives would be removed from Alt-Svc response headers, defaults applied. */
    public static boolean stripsAltSvcH3(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).stripsAltSvcH3();
    }

    /** The drain time and strategy as configured ({@code withDrainTime}, {@code withDrainStrategy}). */
    public static Object[] drain(HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        return new Object[] {b.drainTime, b.drainStrategy};
    }

    /** The health-check path, and whether it passes through, as configured ({@code withHealthCheckPath}). */
    public static Object[] healthCheck(HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        return new Object[] {b.healthCheckPath, b.healthCheckPassThrough};
    }

    /** The admin listener's address and token as configured ({@code withAdmin}, {@code withAdminToken}). */
    public static Object[] admin(HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        return new Object[] {b.adminAddress, b.adminToken};
    }

    /** The command line passed for the admin's {@code /server_info} ({@code withCommandLineOptions}). */
    public static List<String> commandLineOptions(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).commandLineOptions;
    }

    /** The chained proxy retry backoff as configured: {initial, max}, both null when off. */
    public static Duration[] chainedProxyBackoff(HttpProxyServerBootstrap bootstrap) {
        org.microproxy.RetryBackoff p = chainedProxyBackoffPolicy(bootstrap);
        return p.isNone() ? new Duration[] {null, null} : new Duration[] {p.initial(), p.max()};
    }

    /** The chained proxy retry backoff policy as configured. */
    public static org.microproxy.RetryBackoff chainedProxyBackoffPolicy(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).chainedProxyBackoff;
    }

    /** A running server's chained proxy retry backoff: {initial, max}, both zero when off. */
    public static Duration[] chainedProxyBackoff(HttpProxyServer server) {
        org.microproxy.RetryBackoff p = chainedProxyBackoffPolicy(server);
        return new Duration[] {p.initial(), p.max()};
    }

    /** A running server's chained proxy retry backoff policy. */
    public static org.microproxy.RetryBackoff chainedProxyBackoffPolicy(HttpProxyServer server) {
        return ((DefaultHttpProxyServer) server).chainedProxyBackoff;
    }

    /** The host rules as configured: {ignore patterns, allow patterns}. */
    public static List<List<String>> hostRules(HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        return List.of(b.ignoreHosts, b.allowHosts);
    }

    /** The {@code tcp_hosts} patterns, as configured. */
    public static List<String> tcpHosts(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).tcpHosts;
    }

    /** The {@code quic_hosts} patterns, as configured. */
    public static List<String> quicHosts(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).quicHosts;
    }

    /** The reverse proxy upstream as configured, or null. */
    public static ReverseProxyMode reverseProxy(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).reverseProxy;
    }

    /** Whether reverse proxying keeps the client's Host ({@code withKeepHostHeader}). */
    public static boolean keepHostHeader(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).keepHostHeader;
    }

    /** Whether clients' own {@code https://} requests are fetched over TLS ({@code withTlsOrigination}). */
    public static boolean tlsOrigination(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).tlsOrigination;
    }

    /** The port SNI-routed transparent TLS goes to. */
    public static int transparentTlsPort(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).transparentTlsPort;
    }

    /** The transparent QUIC listener's UDP port, -1 for none. */
    public static int transparentQuicPort(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).transparentQuicPort;
    }

    /** Whether TLS with a server that rejects its SNI is retried without it, defaults applied. */
    public static boolean retriesTlsWithoutSni(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).retriesTlsWithoutSni();
    }

    /** The protocol policy of HTTP/{@code version} clients, every field resolved. */
    public static org.microproxy.ProtocolPolicy protocolPolicy(HttpProxyServerBootstrap bootstrap, int version) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).effectivePolicy(version);
    }

    /**
     * Epic #93's limits of HTTP/{@code version} clients as the server reads them ({@link
     * EffectivePolicy#of}, which fails on a field a preset forgot): max requests per connection,
     * max connection duration, drain timeout, request timeout, stream idle timeout (null: the
     * connection's), max stream duration, max headers count, max request headers KiB (0: the
     * protocols' own), the action for headers with underscores.
     */
    public static List<Object> effectiveLimits(HttpProxyServerBootstrap bootstrap, int version) {
        EffectivePolicy p = EffectivePolicy.of(((DefaultHttpProxyServerBootstrap) bootstrap).effectivePolicy(version));
        return java.util.Arrays.asList(p.maxRequestsPerConnection(), p.maxConnectionDuration(), p.drainTimeout(),
                p.requestTimeout(), p.streamIdleTimeout(), p.maxStreamDuration(), p.maxHeadersCount(),
                p.maxRequestHeadersKb(), p.headersWithUnderscoresAction());
    }

    /** The upstream connection limits as configured: {max requests per connection, max duration, drain timeout}. */
    public static List<Object> upstreamConnectionLimits(HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        return List.of(b.upstreamMaxRequestsPerConnection, b.upstreamMaxConnectionDuration, b.upstreamDrainTimeout);
    }

    /** How a reload checks logins as configured: {most at a time, longest in all}. */
    public static List<Object> reloadLogins(HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        return List.of(b.reloadMaxLoginChecks, b.reloadLoginTimeout);
    }

    /** The HTTP/3 options as configured. */
    public static org.microproxy.Http3Options http3Options(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).http3Options;
    }

    /** Whether HTTP/3 alternatives would be removed for clients redirected to the proxy, defaults applied. */
    public static boolean stripsAltSvcH3ForTransparent(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).stripsAltSvcH3ForTransparent();
    }

    /** The reverse-tunnel relay's options ({@code withRelay}, {@code --mode relay}), or null. */
    public static org.microproxy.RelayOptions relay(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).relay;
    }

    /** The reverse-tunnel agent's options ({@code withAgent}, {@code --mode agent:<uri>}), or null. */
    public static org.microproxy.AgentOptions agent(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).agent;
    }

    /** The command line as the admin's {@code /server_info} shows it, secrets redacted. */
    public static java.util.Map<String, Object> redactedCommandLine(HttpProxyServerBootstrap bootstrap) {
        return AdminConfigDump.commandLine(((DefaultHttpProxyServerBootstrap) bootstrap).commandLineOptions);
    }

    /** Parses a properties text as a properties file would be read. */
    public static HttpProxyServerBootstrap fromProperties(java.util.Properties properties) {
        return DefaultHttpProxyServerBootstrap.fromProperties(properties);
    }

    /** The request mirror as configured ({@code withRequestMirror}), or null. */
    public static org.microproxy.extras.RequestMirror requestMirror(HttpProxyServerBootstrap bootstrap) {
        return ((DefaultHttpProxyServerBootstrap) bootstrap).requestMirror;
    }

    /** The filters a running server runs: its filters sources, then the request mirror, then the cache. */
    public static HttpFiltersSource serverFilters(HttpProxyServer server) {
        return ((DefaultHttpProxyServer) server).live().filtersSource;
    }

    /** The settings a running server was started with. */
    public static BootstrapView of(HttpProxyServer server) {
        return of(((DefaultHttpProxyServer) server).config);
    }

    /** The server's current throttle rates, which {@link HttpProxyServer#setThrottle} changes. */
    public static long[] currentThrottle(HttpProxyServer server) {
        DefaultHttpProxyServer s = (DefaultHttpProxyServer) server;
        return new long[] {s.readLimiter.rate(), s.writeLimiter.rate()};
    }

    /** {@return a copy of {@code b}, as a proxy that starts takes one} */
    public static HttpProxyServerBootstrap copy(HttpProxyServerBootstrap b) {
        return ((DefaultHttpProxyServerBootstrap) b).copy();
    }

    /** Whether {@code b} keeps the requests of clients that ended their output. */
    public static boolean halfClosedClients(HttpProxyServerBootstrap b) {
        return ((DefaultHttpProxyServerBootstrap) b).halfClosedClients;
    }
}

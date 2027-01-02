package org.microproxy.impl;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.BiConsumer;
import java.util.function.Function;

/**
 * Every setting, and whether a reload may change it. One that differs and may not change is refused by its name, rather
 * than taken without effect. A test holds the list to the fields of {@link DefaultHttpProxyServerBootstrap}; it is
 * written out, as reflection finds no fields in a native image.
 */
final class LiveFields {

    private LiveFields() {}

    /**
     * A setting.
     *
     * @param name its field
     * @param get its value, equal to another's when nothing changes by it
     * @param take gives the first the second's; null for a setting that changes only with a restart
     */
    private record Setting(String name, Function<DefaultHttpProxyServerBootstrap, Object> get,
            BiConsumer<DefaultHttpProxyServerBootstrap, DefaultHttpProxyServerBootstrap> take) {

        boolean differs(DefaultHttpProxyServerBootstrap a, DefaultHttpProxyServerBootstrap b) {
            return !Objects.equals(get.apply(a), get.apply(b));
        }
    }

    /** One that {@link LiveSettings} takes everything of, or {@link DefaultHttpProxyServer#reload} sets. */
    private static Setting live(String name, Function<DefaultHttpProxyServerBootstrap, Object> get,
            BiConsumer<DefaultHttpProxyServerBootstrap, DefaultHttpProxyServerBootstrap> take) {
        return new Setting(name, get, take);
    }

    private static Setting restart(String name, Function<DefaultHttpProxyServerBootstrap, Object> get) {
        return new Setting(name, get, null);
    }

    private static void replace(Map<String, String> to, Map<String, String> from) {
        to.clear();
        to.putAll(from);
    }

    private static final List<Setting> ALL = List.of(
            live("proxyAuthenticator", b -> b.proxyAuthenticator, (to, from) -> to.proxyAuthenticator = from.proxyAuthenticator),
            live("reloadMaxLoginChecks", b -> b.reloadMaxLoginChecks, (to, from) -> to.reloadMaxLoginChecks = from.reloadMaxLoginChecks),
            live("reloadLoginTimeout", b -> b.reloadLoginTimeout, (to, from) -> to.reloadLoginTimeout = from.reloadLoginTimeout),
            live("destinationPolicy", b -> b.destinationPolicy, (to, from) -> to.destinationPolicy = from.destinationPolicy),
            live("chainProxyManager", b -> b.chainProxyManager, (to, from) -> to.chainProxyManager = from.chainProxyManager),
            live("normalizePath", b -> b.normalizePath, (to, from) -> to.normalizePath = from.normalizePath),
            live("mergeSlashes", b -> b.mergeSlashes, (to, from) -> to.mergeSlashes = from.mergeSlashes),
            live("pathWithEscapedSlashesAction", b -> b.pathWithEscapedSlashesAction, (to, from) -> to.pathWithEscapedSlashesAction = from.pathWithEscapedSlashesAction),
            live("protectedHeaders", b -> b.protectedHeaders, (to, from) -> replace(to.protectedHeaders, from.protectedHeaders)),
            live("strippedRequestHeaders", b -> b.strippedRequestHeaders, (to, from) -> replace(to.strippedRequestHeaders, from.strippedRequestHeaders)),
            live("allowTrace", b -> b.allowTrace, (to, from) -> to.allowTrace = from.allowTrace),
            live("trustedProxies", b -> b.trustedProxies, (to, from) -> to.trustedProxies = from.trustedProxies),
            live("trustedProxyHeader", b -> b.trustedProxyHeader, (to, from) -> to.trustedProxyHeader = from.trustedProxyHeader),
            live("retryPolicy", b -> b.retryPolicy, (to, from) -> to.retryPolicy = from.retryPolicy),
            live("maxInitialLineLength", b -> b.maxInitialLineLength, (to, from) -> to.maxInitialLineLength = from.maxInitialLineLength),
            live("maxHeaderSize", b -> b.maxHeaderSize, (to, from) -> to.maxHeaderSize = from.maxHeaderSize),
            live("maxHeaderSizeSet", b -> b.maxHeaderSizeSet, (to, from) -> to.maxHeaderSizeSet = from.maxHeaderSizeSet),
            live("maxChunkSize", b -> b.maxChunkSize, (to, from) -> to.maxChunkSize = from.maxChunkSize),
            live("reverseRoutes", b -> b.reverseRoutes, (to, from) -> to.reverseRoutes = from.reverseRoutes),
            live("forwardedHeaders", b -> b.forwardedHeaders, (to, from) -> to.forwardedHeaders = from.forwardedHeaders),
            live("forwardedHost", b -> b.forwardedHost, (to, from) -> to.forwardedHost = from.forwardedHost),
            live("jwtProviders", b -> b.jwtProviders, (to, from) -> to.jwtProviders = from.jwtProviders),
            live("jwtBypassCorsPreflight", b -> b.jwtBypassCorsPreflight, (to, from) -> to.jwtBypassCorsPreflight = from.jwtBypassCorsPreflight),
            live("circuitBreakers", b -> b.circuitBreakers, (to, from) -> to.circuitBreakers = from.circuitBreakers),
            live("circuitBreakersGiven", b -> b.circuitBreakersGiven, (to, from) -> to.circuitBreakersGiven = from.circuitBreakersGiven),
            live("allowChunkedLength", b -> b.allowChunkedLength, (to, from) -> to.allowChunkedLength = from.allowChunkedLength),
            live("idleConnectionTimeout", b -> b.idleConnectionTimeout, (to, from) -> to.idleConnectionTimeout = from.idleConnectionTimeout),
            live("connectTimeoutMs", b -> b.connectTimeoutMs, (to, from) -> to.connectTimeoutMs = from.connectTimeoutMs),
            live("readThrottleBytesPerSecond", b -> b.readThrottleBytesPerSecond, (to, from) -> to.readThrottleBytesPerSecond = from.readThrottleBytesPerSecond),
            live("writeThrottleBytesPerSecond", b -> b.writeThrottleBytesPerSecond, (to, from) -> to.writeThrottleBytesPerSecond = from.writeThrottleBytesPerSecond),
            live("allProtocolsPolicy", b -> b.allProtocolsPolicy.build(), (to, from) -> to.allProtocolsPolicy = from.allProtocolsPolicy),
            live("http1Policy", b -> b.http1Policy.build(), (to, from) -> to.http1Policy = from.http1Policy),
            live("http2Policy", b -> b.http2Policy.build(), (to, from) -> to.http2Policy = from.http2Policy),
            live("http3Policy", b -> b.http3Policy.build(), (to, from) -> to.http3Policy = from.http3Policy),
            live("groups", b -> b.groups, (to, from) -> to.groups = from.groups),
            restart("name", b -> b.name),
            restart("requestedAddress", b -> b.requestedAddress),
            restart("port", b -> b.port),
            restart("listenerGiven", b -> b.listenerGiven),
            restart("allowLocalOnly", b -> b.allowLocalOnly),
            restart("allowOpenProxy", b -> b.allowOpenProxy),
            restart("sslContextSource", b -> b.sslContextSource),
            restart("authenticateSslClients", b -> b.authenticateSslClients),
            restart("mitmManager", b -> b.mitmManager),
            restart("filtersSource", b -> b.filtersSource),
            restart("httpCache", b -> b.httpCache),
            restart("requestMirror", b -> b.requestMirror),
            restart("stats", b -> b.stats),
            restart("tracer", b -> b.tracer),
            restart("failureResponder", b -> b.failureResponder),
            restart("transparent", b -> b.transparent),
            restart("transparentTlsPort", b -> b.transparentTlsPort),
            restart("transparentQuicPort", b -> b.transparentQuicPort),
            restart("ignoreHosts", b -> b.ignoreHosts),
            restart("tcpHosts", b -> b.tcpHosts),
            restart("quicHosts", b -> b.quicHosts),
            restart("allowHosts", b -> b.allowHosts),
            restart("reverseProxy", b -> b.reverseProxy),
            restart("keepHostHeader", b -> b.keepHostHeader),
            restart("socksServer", b -> b.socksServer),
            restart("socksDetection", b -> b.socksDetection),
            restart("relay", b -> b.relay),
            restart("agent", b -> b.agent),
            restart("tunnelServiceForTests", b -> b.tunnelServiceForTests),
            restart("serverSocketsForTests", b -> b.serverSocketsForTests),
            restart("happyEyeballs", b -> b.happyEyeballs),
            restart("happyEyeballsDelay", b -> b.happyEyeballsDelay),
            restart("socketBuffers", b -> b.socketBuffers),
            restart("tlsHandshakeTimeout", b -> b.tlsHandshakeTimeout),
            restart("littleProxyCompatibility", b -> b.littleProxyCompatibility),
            restart("serverResolver", b -> b.serverResolver),
            restart("clusterLookup", b -> b.clusterLookup),
            restart("activityTrackers", b -> b.activityTrackers),
            restart("localAddress", b -> b.localAddress),
            restart("allowRequestToOriginServer", b -> b.allowRequestToOriginServer),
            restart("tlsOrigination", b -> b.tlsOrigination),
            restart("proxyAlias", b -> b.proxyAlias),
            restart("requestDecompression", b -> b.requestDecompression),
            restart("proxyProtocolMode", b -> b.proxyProtocolMode),
            restart("proxyProtocolTrustedSources", b -> b.proxyProtocolTrustedSources),
            restart("sharedClientAddresses", b -> b.sharedClientAddresses),
            restart("sendProxyProtocol", b -> b.sendProxyProtocol),
            restart("halfClosedClients", b -> b.halfClosedClients),
            restart("maxWebSocketFrameBufferSize", b -> b.maxWebSocketFrameBufferSize),
            restart("maxWebSocketMessageSize", b -> b.maxWebSocketMessageSize),
            restart("sharedServerConnectionPool", b -> b.sharedServerConnectionPool),
            restart("serverConnectionPoolType", b -> b.serverConnectionPoolType),
            restart("maxConnectionsPerHost", b -> b.maxConnectionsPerHost),
            restart("maxConnections", b -> b.maxConnections),
            restart("maxHeldBodyBytes", b -> b.maxHeldBodyBytes),
            restart("fitMemoryLimit", b -> b.fitMemoryLimit),
            restart("socketMemoryForTests", b -> b.socketMemoryForTests),
            restart("descriptorsForTests", b -> b.descriptorsForTests),
            restart("cloned", b -> b.cloned),
            restart("clonedFit", b -> b.clonedFit),
            restart("globalDownstreamMaxConnections", b -> b.globalDownstreamMaxConnections),
            restart("maxConnectionsPerClient", b -> b.maxConnectionsPerClient),
            restart("sharedDownstreamLimits", b -> b.sharedDownstreamLimits),
            restart("sharedAgentLimits", b -> b.sharedAgentLimits),
            restart("outlierDetection", b -> b.outlierDetection),
            restart("chainedProxyHealthCheck", b -> b.chainedProxyHealthCheck),
            restart("healthCheckedProxies", b -> b.healthCheckedProxies),
            restart("poolIdleTimeout", b -> b.poolIdleTimeout),
            restart("upstreamMaxRequestsPerConnection", b -> b.upstreamMaxRequestsPerConnection),
            restart("upstreamMaxConnectionDuration", b -> b.upstreamMaxConnectionDuration),
            restart("upstreamDrainTimeout", b -> b.upstreamDrainTimeout),
            restart("poolSharedMitmConnections", b -> b.poolSharedMitmConnections),
            restart("poolPerRequestInMitm", b -> b.poolPerRequestInMitm),
            restart("chainedProxyBackoff", b -> b.chainedProxyBackoff),
            restart("tlsProtocols", b -> b.tlsProtocols),
            restart("altSvcH3Stripping", b -> b.altSvcH3Stripping),
            restart("http2", b -> b.http2),
            restart("http2Upstream", b -> b.http2Upstream),
            restart("http2Cleartext", b -> b.http2Cleartext),
            restart("http2CleartextOnly", b -> b.http2CleartextOnly),
            restart("http2Options", b -> b.http2Options),
            restart("http3", b -> b.http3),
            restart("http3Upstream", b -> b.http3Upstream),
            restart("http3UpstreamHosts", b -> b.http3UpstreamHosts),
            restart("http3Options", b -> b.http3Options),
            restart("connectUdp", b -> b.connectUdp),
            restart("frameInterceptor", b -> b.frameInterceptor),
            restart("hookFailureModeAllow", b -> b.hookFailureModeAllow),
            restart("scriptCallObserver", b -> b.scriptCallObserver),
            restart("tcpInterceptor", b -> b.tcpInterceptor),
            restart("udpInterceptor", b -> b.udpInterceptor),
            restart("quicInterceptor", b -> b.quicInterceptor),
            restart("quicFraming", b -> b.quicFraming),
            restart("drainTime", b -> b.drainTime),
            restart("drainStrategy", b -> b.drainStrategy),
            restart("healthCheckPath", b -> b.healthCheckPath),
            restart("healthCheckPassThrough", b -> b.healthCheckPassThrough),
            restart("adminAddress", b -> b.adminAddress),
            restart("adminToken", b -> b.adminToken),
            restart("adminInsecure", b -> b.adminInsecure),
            restart("statsAddress", b -> b.statsAddress),
            restart("statsPaths", b -> b.statsPaths),
            restart("readinessCheck", b -> b.readinessCheck),
            restart("overloadManager", b -> b.overloadManager),
            restart("commandLineOptions", b -> b.commandLineOptions),
            restart("groupDirection", b -> b.groupDirection),
            restart("fileWithoutGroups", b -> b.fileWithoutGroups),
            restart("logQueryValues", b -> b.logQueryValues));

    /** {@return the names of all settings (for tests)} */
    static List<String> names() {
        return ALL.stream().map(Setting::name).toList();
    }

    /** The value of the setting {@code name}, as it is compared. */
    static Object value(String name, DefaultHttpProxyServerBootstrap of) {
        for (Setting s : ALL) if (s.name().equals(name)) return s.get().apply(of);
        throw new IllegalArgumentException("no setting " + name);
    }

    /** The names of the settings that differ in {@code to} and cannot change while the proxy runs; no values. */
    static Set<String> needingRestart(DefaultHttpProxyServerBootstrap from, DefaultHttpProxyServerBootstrap to) {
        Set<String> names = new TreeSet<>();
        for (Setting s : ALL) {
            if (s.take() == null && s.differs(from, to)) names.add(s.name());
        }
        // (Its routes change, but not whether it is a reverse proxy by routes.)
        if ((from.reverseRoutes == null) != (to.reverseRoutes == null)) names.add("reverseRoutes");
        // (Nor whether it has groups, by which everything else is judged.)
        if ((from.groups == null) != (to.groups == null)) names.add("groups");
        return names;
    }

    /** The names of those that can change and differ between {@code a} and {@code b}. */
    static Set<String> differing(DefaultHttpProxyServerBootstrap a, DefaultHttpProxyServerBootstrap b) {
        Set<String> names = new TreeSet<>();
        for (Setting s : ALL) {
            if (s.take() != null && s.differs(a, b)) names.add(s.name());
        }
        return names;
    }

    /** Gives {@code to} the settings {@code names} of {@code from}. */
    static void take(DefaultHttpProxyServerBootstrap from, DefaultHttpProxyServerBootstrap to, Set<String> names) {
        DefaultHttpProxyServerBootstrap copy = from.copy(); // (whose builders and maps are nobody else's)
        for (Setting s : ALL) {
            if (s.take() != null && names.contains(s.name())) s.take().accept(to, copy);
        }
    }
}

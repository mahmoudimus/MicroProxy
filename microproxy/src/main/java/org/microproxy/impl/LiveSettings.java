package org.microproxy.impl;

import java.util.Objects;
import java.util.concurrent.ThreadLocalRandom;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.extras.RequestMirror;

/**
 * The settings of a proxy that requests are judged and sent by, and that may change while it runs:
 * its routes and path rules, its login, its filters, its limits and header rules. Immutable, but for
 * what the parts count ({@link ClusterBalancer}, filters). A request takes the one in use as it starts
 * ({@link DefaultHttpProxyServer#live()}) and goes by it to its end, so that no request is judged by one
 * version and sent by another.
 *
 * <p>What a proxy listens on, connects through and keeps connections with is not here: that is {@link
 * DefaultHttpProxyServer}'s, for as long as it runs.
 */
final class LiveSettings {

    /** Picks the cluster of a reverse proxy's requests ({@code withReverseRoutes}); null without routes. */
    final RouteTable routes;
    /** The servers of {@link #routes}, the operator's own destinations. */
    final java.util.Set<DestinationGuard.Configured> servers;
    /** Normalizes request paths before anything routes on them; null when it would change nothing. */
    final PathNormalizer pathNormalizer;
    final ProxyAuthenticator proxyAuthenticator;
    final HttpFiltersSource filtersSource;
    /** Envoy's retry policy for requests to servers ({@link org.microproxy.HttpProxyServerBootstrap#withRetryPolicy}); null for none. */
    final org.microproxy.RetryPolicy retryPolicy;
    /** Headers removed from every request right before it is written upstream; empty for none. */
    final String[] strippedRequestHeaders;
    /** Whether {@link #strippedRequestHeaders} removes {@code traceparent}, so a tracer injects its own context only. */
    final boolean stripsTracingHeaders;
    /** The fields a {@code Connection} token cannot remove from a message. */
    final ProtectedHeaders protectedHeaders;
    /** Whether {@code TRACE} requests are forwarded rather than refused. */
    final boolean allowTrace;
    /** The hops whose {@code X-Forwarded-For} and {@code Forwarded} name the client; {@link ProxyProtocol.TrustedSources#none()} trusts none. */
    final ProxyProtocol.TrustedSources trustedProxies;
    /** The one forwarding header the trusted hops write ({@code --trusted-proxy-header}). */
    final ClientAddresses.Header trustedProxyHeader;
    /** What is done with the fields that tell the servers who the client is; {@code KEEP} where they are not the operator's. */
    final org.microproxy.ForwardedHeadersAction forwardedHeaders;
    final boolean forwardedHost;
    /**
     * The limits servers' responses are read with: {@code withMaxHeaderSize} and HTTP/1 clients'
     * {@code max_headers_count} (the one every protocol has, unless HTTP/1's policy overrides it).
     * Clients' request heads have their own: {@link #limits(int)}.
     */
    final HttpCodec.Limits limits;
    /** The limits of clients' request heads, by HTTP major version (index 0 unused). */
    private final HttpCodec.Limits[] requestLimits;
    /** The protocol policies of HTTP/1, HTTP/2 and HTTP/3 clients, by major version (index 0 unused). */
    private final EffectivePolicy[] policies;

    /**
     * Checks the JSON Web Tokens of a reverse proxy's requests ({@code withJwtProviders}); null without providers. With the
     * routes, as these name its providers.
     */
    final JwtAuthentication jwt;
    /** Whether the proxy may serve more people than one. */
    final boolean otherUsers;
    /** Whether more than a request's URL decides where it goes, or who may have the answer: no cache can tell. */
    final boolean routesBeyondUrl;
    /** Asks {@link #proxyAuthenticator} about those that another let in before. */
    final LoginsAgain loginsAgain;
    /** Chooses the chained proxies; null for none. */
    final org.microproxy.ChainedProxyManager chainProxyManager;
    /** Which destinations may be connected to. */
    final org.microproxy.DestinationPolicy destinations;
    /** Asks the groups of {@link #config}; null without groups. */
    final GroupAnswers groups;
    /** What the group has whose requests go by these; null where there are no groups, or none is known yet. */
    final org.microproxy.GroupSettings group;
    /** Why nobody's requests go by these; null if somebody's do. */
    final GroupConnections.Refusal refused;
    /** The settings as they were given: what a reload starts from. */
    final DefaultHttpProxyServerBootstrap config;

    /**
     * @param mirrorTargets resolves what copies of requests go to, as the proxy does
     * @param jwt checks the tokens that the routes ask for; null for none
     */
    LiveSettings(DefaultHttpProxyServerBootstrap b, RequestMirror.TargetResolver mirrorTargets, JwtAuthentication jwt) {
        this(b, mirrorTargets, jwt, null);
    }

    /** @param before the settings in use until now, whose parts are kept where they are equal; null for none */
    LiveSettings(DefaultHttpProxyServerBootstrap b, RequestMirror.TargetResolver mirrorTargets, JwtAuthentication jwt,
            LiveSettings before) {
        this.jwt = jwt;
        this.pathNormalizer = PathNormalizer.of(b.normalizesPath(), b.mergesSlashes(), b.escapedSlashes());
        // (Its rewritten paths are checked by the same rules: they change together.)
        this.routes = b.reverseRoutes == null ? null : new RouteTable(b.reverseRoutes, n -> ThreadLocalRandom.current().nextLong(n), pathNormalizer,
                b.keepHostHeader, before == null ? null : before.routes);
        this.servers = DestinationGuard.servers(b.reverseRoutes, b.jwtProviders);
        this.proxyAuthenticator = before != null && Objects.equals(before.proxyAuthenticator, b.proxyAuthenticator)
                ? before.proxyAuthenticator : b.proxyAuthenticator;
        this.loginsAgain = new LoginsAgain(proxyAuthenticator, b.reloadMaxLoginChecks, b.reloadLoginTimeout,
                before == null ? null : before.loginsAgain);
        this.destinations = before != null && before.destinations.equals(b.destinationPolicy)
                ? before.destinations : b.destinationPolicy;
        this.chainProxyManager = before != null && Objects.equals(before.chainProxyManager, b.chainProxyManager)
                ? before.chainProxyManager : b.chainProxyManager;
        this.config = b;
        this.otherUsers = DefaultHttpProxyServer.otherUsers(b) != null;
        this.routesBeyondUrl = DefaultHttpProxyServer.routesBeyondUrl(b);
        // The cache runs last, so other filters see requests before it answers them; the mirror
        // just before it, so it copies requests as they leave the other filters.
        // (The mirror as this proxy's: another proxy with the same one, a clone say, has its own resolver.)
        this.filtersSource = b.httpCache == null && b.requestMirror == null ? b.filtersSource
                : HttpFiltersChain.of(b.filtersSource, b.requestMirror == null ? null
                        : b.requestMirror.resolvingWith(mirrorTargets), b.httpCache);
        this.limits = new HttpCodec.Limits(b.maxInitialLineLength, b.maxHeaderSize, b.maxChunkSize,
                b.effectivePolicy(1).maxHeadersCount().orElse(0));
        this.policies = new EffectivePolicy[] {null, EffectivePolicy.of(b.effectivePolicy(1)),
                EffectivePolicy.of(b.effectivePolicy(2)), EffectivePolicy.of(b.effectivePolicy(3))};
        this.requestLimits = new HttpCodec.Limits[4];
        for (int version = 1; version <= 3; version++) {
            // max_request_headers_kb replaces the default header size, not a withMaxHeaderSize.
            int kib = policies[version].maxRequestHeadersKb();
            requestLimits[version] = new HttpCodec.Limits(b.maxInitialLineLength,
                    kib > 0 && !b.maxHeaderSizeSet ? kib * 1024 : b.maxHeaderSize, b.maxChunkSize,
                    policies[version].maxHeadersCount());
        }
        this.retryPolicy = b.retryPolicy;
        this.protectedHeaders = new ProtectedHeaders(b.protectedHeaders.values());
        this.allowTrace = b.allowTrace;
        this.trustedProxies = b.trustedProxies;
        this.trustedProxyHeader = b.trustedProxyHeader;
        this.forwardedHeaders = b.servesOwnOrigins() ? b.forwardedHeaders : org.microproxy.ForwardedHeadersAction.KEEP;
        this.forwardedHost = b.forwardedHost;
        this.strippedRequestHeaders = b.strippedRequestHeaders.values().toArray(String[]::new);
        this.stripsTracingHeaders = b.strippedRequestHeaders.containsKey("traceparent");
        GroupAnswers asked = before == null ? null : before.groups;
        this.groups = b.groups == null ? null : asked != null && asked.of(b.groups) ? asked : new GroupAnswers(b.groups, b.tlsHandshakeTimeout, asked);
        this.group = null;
        this.refused = null;
    }

    /**
     * The settings {@code all} for the requests of one group: its routes, and no server but its own.
     *
     * @param group what the group has
     * @param before those of the same group until now, whose clusters keep their places where they are equal; null for none
     */
    LiveSettings(LiveSettings all, org.microproxy.GroupSettings group, LiveSettings before) {
        this(all, group, all.config.servesInboundGroups() ? group.routes().orElse(GroupConnections.NOWHERE) : null, before == null ? null : before.routes, null);
    }

    /** The settings {@code all} for what is nobody's, because of {@code refused}: they lead nowhere. */
    LiveSettings(LiveSettings all, GroupConnections.Refusal refused) {
        this(all, null, GroupConnections.NOWHERE, null, refused);
    }

    private LiveSettings(LiveSettings all, org.microproxy.GroupSettings group, org.microproxy.ReverseRoutes routes, RouteTable before,
            GroupConnections.Refusal refused) {
        this.groups = all.groups;
        this.group = group;
        this.refused = refused;
        this.pathNormalizer = all.pathNormalizer;
        // (A group's clients that log in name their servers themselves.)
        this.routes = routes == null ? null : new RouteTable(routes, n -> ThreadLocalRandom.current().nextLong(n), pathNormalizer, all.config.keepHostHeader, before);
        // (What may be connected to is the group's to say, by which the guard judges: see DestinationGuard#ownOperator.)
        this.servers = java.util.Set.of();
        this.proxyAuthenticator = all.proxyAuthenticator;
        this.filtersSource = all.filtersSource;
        this.retryPolicy = all.retryPolicy;
        this.strippedRequestHeaders = all.strippedRequestHeaders;
        this.stripsTracingHeaders = all.stripsTracingHeaders;
        this.protectedHeaders = all.protectedHeaders;
        this.allowTrace = all.allowTrace;
        this.trustedProxies = all.trustedProxies;
        this.trustedProxyHeader = all.trustedProxyHeader;
        this.forwardedHeaders = all.forwardedHeaders;
        this.forwardedHost = all.forwardedHost;
        this.limits = all.limits;
        this.requestLimits = all.requestLimits;
        this.policies = all.policies;
        this.jwt = all.jwt;
        this.otherUsers = all.otherUsers;
        this.routesBeyondUrl = all.routesBeyondUrl;
        this.loginsAgain = all.loginsAgain;
        this.chainProxyManager = all.chainProxyManager;
        this.destinations = all.destinations;
        this.config = all.config;
    }

    /** Whether these are of a group whose clients log in: they name their servers themselves, and its list says which they may reach. */
    boolean outbound() {
        return group != null && routes == null;
    }

    /** Fails if these are of a proxy with groups, and no group's: nobody's request is served by them. */
    void someones() {
        if (groups != null && group == null) throw new IllegalStateException("a request without a group");
    }

    /** The policy of clients that speak HTTP major version {@code version} (1, 2 or 3). */
    EffectivePolicy policy(int version) {
        return policies[version >= 1 && version <= 3 ? version : 1];
    }

    /** The limits of the request heads of clients that speak HTTP major version {@code version} (1, 2 or 3). */
    HttpCodec.Limits limits(int version) {
        return requestLimits[version >= 1 && version <= 3 ? version : 1];
    }
}

package org.microproxy.impl;

import java.lang.System.Logger.Level;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import org.microproxy.DestinationPolicy;
import org.microproxy.HeadersWithUnderscoresAction;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.PathWithEscapedSlashesAction;
import org.microproxy.ProtocolPolicy;
import org.microproxy.ProxyProtocolMode;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.FaultInjection;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.extras.LooseServerRules;
import org.microproxy.extras.StickyCookie;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SslContexts;

/**
 * The settings in use that take away a protection the proxy has by default: the one place that knows
 * them. A proxy that starts logs one line for each, and {@code /config_dump} has them as {@code
 * security_warnings}. A setting that has no effect, or that is set to its safe value, is not one.
 *
 * <p>A new setting that weakens something is added to {@link #of}.
 */
final class SecurityWarnings {

    private static final System.Logger LOG = System.getLogger(SecurityWarnings.class.getName());

    /** The longest wait for logins at a reload that nothing is said of. */
    private static final java.time.Duration RELOAD_LOGIN_TIMEOUT = java.time.Duration.ofMinutes(1);
    /** How many backends a warning names. */
    private static final int NAMES = 20;

    /**
     * A protection taken away.
     *
     * @param key tells it from the others, and is the same in other settings that have it too
     * @param setting the property's name
     * @param allows what it lets an attacker do
     * @param restore the option that brings the protection back
     */
    record Warning(String key, String setting, String allows, String restore) {

        Warning(String setting, String allows, String restore) {
            this(setting, setting, allows, restore);
        }

        /** In a sentence that begins with the setting. */
        String said() {
            return setting + ": " + allows;
        }

        Map<String, Object> dump() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("setting", setting);
            m.put("allows", allows);
            m.put("restore", restore);
            return m;
        }
    }

    /**
     * What only the objects among the settings can tell, asked once: a certificate source may build a
     * context or read its files again each time it is asked.
     *
     * @param publicClientCa whether the CA of the listener's client certificates is a public one
     * @param anyClientCertificate whether the listener takes any client certificate
     * @param trustsEveryServer whether interception checks no server's certificate
     */
    record Seen(boolean publicClientCa, boolean anyClientCertificate, boolean trustsEveryServer) {

        /**
         * Asks the objects of {@code b}. For settings that no proxy runs with yet: one that runs has asked
         * ({@link DefaultHttpProxyServer#seen}), which holds for others too that have the same certificate
         * source, with files that did not change, and the same MITM manager.
         */
        static Seen of(DefaultHttpProxyServerBootstrap b) {
            return of(b, b.sslContextSource == null ? null : b.sslContextSource.getSslContext());
        }

        /**
         * What a server knows as it is made.
         *
         * @param context what {@code b}'s certificate source gave, null without one: it is not asked again
         */
        static Seen of(DefaultHttpProxyServerBootstrap b, javax.net.ssl.SSLContext context) {
            boolean certificates = b.requiresClientCertificates();
            boolean publicCa = certificates && b.sslContextSource instanceof org.microproxy.tls.CertificateFiles files
                    && files.clientCaIsPublic();
            return new Seen(publicCa, certificates && !publicCa
                    && SslContexts.trustsAll(SslContexts.trustManagerOf(context)),
                    SecurityWarnings.trustsEveryServer(b));
        }
    }

    private SecurityWarnings() {}

    /** How far clocks may differ, and how long a key that its issuer withdrew may count, before that is warned of. */
    private static final java.time.Duration MOST_SKEW = java.time.Duration.ofMinutes(5);
    private static final java.time.Duration OLDEST_KEYS = java.time.Duration.ofDays(7);

    /** What the providers of JSON Web Tokens take that they need not, and routes whose tokens a client can choose. */
    private static void tokens(DefaultHttpProxyServerBootstrap b, List<Warning> out) {
        if (b.jwtProviders.isEmpty()) return;
        if (b.jwtBypassCorsPreflight) {
            out.add(new Warning("jwt_bypass_cors_preflight", "CORS preflights, which anybody can send, reach the servers without a token",
                    "leave out --jwt-bypass-cors-preflight"));
        }
        for (org.microproxy.JwtProvider p : b.jwtProviders) {
            String setting = "jwt_provider." + p.name();
            if (p.audiences().contains(org.microproxy.JwtProvider.ANY_AUDIENCE)) {
                out.add(new Warning(setting + " audiences", setting, "a token that the issuer made for any other service counts here, so whoever"
                        + " runs one of them can act as its users", "name this service in audiences: instead of *"));
            }
            if (!p.requireExpiration()) {
                out.add(new Warning(setting + " require_expiration", setting, "a token without an end, once stolen, counts for good",
                        "leave out require_expiration:false"));
            }
            if (p.clockSkew().compareTo(MOST_SKEW) > 0) {
                out.add(new Warning(setting + " clock_skew_seconds", setting, "a stolen token counts for " + p.clockSkew().toSeconds()
                        + " seconds after its end", "clock_skew_seconds:60"));
            }
            if (p.remoteJwks().isPresent() && p.cacheDuration().plus(p.maxStale()).compareTo(OLDEST_KEYS) > 0) {
                out.add(new Warning(setting + " max_stale_ms", setting, "whoever has a key that the issuer withdrew, and keeps the proxy from"
                        + " fetching the new ones, can sign tokens for " + p.cacheDuration().plus(p.maxStale()).toDays() + " days",
                        "leave out max_stale_ms and cache_duration_ms, or lower them"));
            }
        }
        if (b.reverseRoutes == null) return;
        List<org.microproxy.ReverseRoutes.Route> routes = b.reverseRoutes.routes();
        for (int i = 0; i < routes.size(); i++) {
            if (!routes.get(i).jwtClientChooses()) continue;
            if (RouteTable.leads(routes, routes.get(i)) != RouteTable.Leads.NOWHERE) {
                out.add(new Warning("jwt_client_chooses " + (i + 1), "jwt_client_chooses", "what another route asks other tokens for is"
                        + " reached through the rewrite of the route \"" + routes.get(i) + "\" with the tokens of that one",
                        "leave out jwt_client_chooses:true"));
                continue;
            }
            for (org.microproxy.ReverseRoutes.Route later : routes.subList(i + 1, routes.size())) {
                String how = RouteTable.walkedRound(routes.get(i), later, b.keepHostHeader);
                if (how == null) continue;
                out.add(new Warning("jwt_client_chooses " + (i + 1), "jwt_client_chooses", "a client chooses by " + how + " which tokens it needs,"
                        + " on the route \"" + routes.get(i) + "\", unless a filter sets that and removes the client's own",
                        "leave out jwt_client_chooses:true, and give both routes the same jwt:"));
                break;
            }
        }
    }

    /** Logs the warnings of {@code server}, but for those a server it is a clone of has logged. */
    static void log(DefaultHttpProxyServer server) {
        Set<String> told = server.live().config.securityWarningsTold;
        for (Warning w : list(server)) {
            if (told.add(w.key())) log(server, w);
        }
    }

    /**
     * Logs, for the first one that {@code server} or one it is a clone of connects to, that the chained proxy at
     * {@code address} may have a certificate for any name: only the proxy itself knows, and it may be another for
     * each request.
     */
    static void anyProxyName(DefaultHttpProxyServer server, InetSocketAddress address) {
        String setting = "ChainedProxy.verifiesHostName";
        if (!server.live().config.securityWarningsTold.add(setting)) return;
        log(server, new Warning(setting, "whoever is between this proxy and the chained proxy "
                + new HostAndPort(address.getHostString(), address.getPort()) + " gets its login and sees the requests,"
                + " with a certificate for any name that the proxy's SSLContext trusts",
                "return true, and give the chained proxy a certificate for the name it is reached by"));
    }

    private static void log(DefaultHttpProxyServer server, Warning w) {
        try {
            LOG.log(Level.WARNING, server.name + " security warning setting=" + w.setting() + " allows: " + w.allows()
                    + ". To restore the protection: " + w.restore());
        } catch (RuntimeException | StackOverflowError e) {
            // (A logger that fails: the proxy serves already, and /config_dump has the line.)
        }
    }

    /** Logs {@code weaker}, what a reload of {@code server} took away, whether it was logged at some time or not. */
    static void logWeaker(DefaultHttpProxyServer server, List<Warning> weaker) {
        for (Warning w : weaker) {
            server.live().config.securityWarningsTold.add(w.key());
            log(server, w);
        }
    }

    /** {@return what {@code server} would weaken with the settings {@code b}, modifiable} It never fails, as {@link #list(DefaultHttpProxyServer)}. */
    static List<Warning> list(DefaultHttpProxyServer server, DefaultHttpProxyServerBootstrap b, Seen seen) {
        try {
            return new ArrayList<>(of(b, seen, server.getListenAddress(), server.getAdminAddress(), server.getStatsListenerAddress()));
        } catch (RuntimeException | StackOverflowError e) {
            return new ArrayList<>(List.of(failed(e)));
        }
    }

    private static Warning failed(Throwable e) {
        return new Warning("security_warnings", "it is not known what the settings allow, as looking at them failed: " + e,
                "report this, please");
    }

    /**
     * {@return what {@code server}'s settings weaken} It never fails: a proxy that serves is not to stop, or
     * its start to be undone by half, for what is only said of it. That the list could not be made is said.
     */
    static List<Warning> list(DefaultHttpProxyServer server) {
        try {
            return of(server);
        } catch (RuntimeException | StackOverflowError e) {
            return List.of(failed(e));
        }
    }

    /** {@return what {@code server}'s settings weaken, as {@link #of(DefaultHttpProxyServerBootstrap)}, with the ports it has} */
    static List<Warning> of(DefaultHttpProxyServer server) {
        return of(server.live().config, server.seen, server.getListenAddress(), server.getAdminAddress(),
                server.getStatsListenerAddress());
    }

    /**
     * What the settings {@code b} weaken: told by them alone, whether a proxy runs with them or not, and
     * nothing is changed, logged or asked for. Each setting is there once, but for the rules for servers,
     * which are there one by one.
     *
     * @param seen what the objects among the settings said
     * @return one for each, with nothing that is secret
     */
    static List<Warning> of(DefaultHttpProxyServerBootstrap b, Seen seen) {
        return of(b, seen, null, null, null);
    }

    /** With the addresses that listeners are bound to, null for those that are not. */
    private static List<Warning> of(DefaultHttpProxyServerBootstrap b, Seen seen, InetSocketAddress listens,
            InetSocketAddress adminListens, InetSocketAddress statsListens) {
        List<Warning> out = new ArrayList<>();
        InetSocketAddress open = b.openAddress(seen.publicClientCa());
        if (open != null) {
            out.add(new Warning("allow_open_proxy", "anyone who can reach " + AdminServer.hostPort(listens != null ? listens : open)
                    + (b.agent != null ? " can use this agent's backend without the relay's login" : " can use this proxy without"
                            + " a login, and send traffic in its name"), b.agent != null ? "a listener on loopback" : "--proxy-auth-file"
                            + " (withProxyAuthenticator) or a listener on loopback, instead of --allow-open-proxy"));
        }
        clearText(b, listens, adminListens, out);
        opened(b, out);
        if ((b.http3 || b.transparentQuicPort >= 0) && b.http3Options.quicWithoutProxyProtocol()
                && b.proxyProtocolMode == org.microproxy.ProxyProtocolMode.REQUIRED) {
            out.add(new Warning("quic_without_proxy_protocol", "clients over QUIC are served without the PROXY header that TCP"
                    + " connections must have: whoever reaches the UDP port goes round the load balancer",
                    "leave out --quic-without-proxy-protocol, and turn QUIC off here"));
        }
        destinations(b, out);
        if (seen.trustsEveryServer() && b.relay == null) {
            out.add(new Warning("mitm_trust_all", "whoever is on the way to a server can pose as it, and read and change"
                    + " what clients send and get", "leave out --mitm-trust-all; for a private CA use"
                    + " SslContexts.systemDefaultPlus"));
        }
        if (on(b, 1) && b.effectivePolicy(1).allowChunkedLength().orElse(false)) {
            out.add(new Warning("allow_chunked_length", "a request with both Transfer-Encoding and Content-Length passes, which"
                    + " a server or proxy in front that reads it otherwise takes for two (request smuggling)",
                    "leave out --allow-chunked-length"));
        }
        if (b.allowTrace) {
            out.add(new Warning("allow_trace", "a server that answers TRACE repeats the request, its cookies and passwords"
                    + " included, to whoever can make a client send one", "leave out --allow-trace"));
        }
        if (b.adminAddress != null && b.adminToken == null && !AdminServer.isLoopback(b.adminAddress)) {
            out.add(new Warning("admin_insecure", "the admin listener "
                    + AdminServer.hostPort(adminListens != null ? adminListens : b.adminAddress) + " is not loopback and has no token: whoever"
                    + " can reach it can stop or drain the proxy, change its log levels and read its configuration",
                    "--admin-token-file, or a loopback --admin-address, without --admin-insecure"));
        }
        if (b.statsAddress != null && !AdminServer.isLoopback(b.statsAddress)) {
            out.add(new Warning("stats_address", "whoever can reach "
                    + AdminServer.hostPort(statsListens != null ? statsListens : b.statsAddress) + " can read the statistics, with the names of servers, backends and users in them", "--stats-port, which"
                    + " listens on loopback, or a firewall that lets in only what reads them"));
        }
        if (seen.publicClientCa()) {
            out.add(new Warning("listener_client_ca", "anybody can get a certificate that the listener lets in, as its clients'"
                    + " CA is a public one, or of one", "--listener-client-ca with a CA of your own"));
        }
        if (seen.anyClientCertificate()) {
            out.add(new Warning("withAuthenticateSslClients", "any client can make a certificate that the listener lets in, as"
                    + " its SSLContext trusts every one", "an SSLContext that trusts the clients' CA alone"));
        }
        if (b.http3Options.zeroRtt() && on(b, 3)) {
            out.add(new Warning("http3_0rtt", "whoever records a client's first packets can send its GET, HEAD and OPTIONS"
                    + " requests again", "leave out --http3-0rtt"));
        }
        if (b.relay != null && b.relay.allowPlaintextForTests() || b.agent != null && b.agent.allowPlaintextForTests()) {
            out.add(new Warning("tunnel_allow_plaintext", "whoever is on the way between agent and relay can read the tunnel's"
                    + " token and all requests, and serve as that agent", "leave out --tunnel-allow-plaintext"));
        }
        if (b.proxyProtocolMode != ProxyProtocolMode.OFF && trustsTheInternet(b.proxyProtocolTrustedSources)) {
            out.add(new Warning("proxy_protocol_trusted_sources", "whoever can reach the listener can claim any client address in"
                    + " a PROXY header, which limits, logs, credential bindings and rules then believe",
                    "--proxy-protocol-trusted-sources with the load balancers' addresses instead of any"));
        }
        if (b.agent != null && b.agent.trust() != null && SslContexts.trustsAll(SslContexts.trustManagerOf(b.agent.trust()))) {
            out.add(new Warning("AgentOptions.trust", "whoever is on the way to the relay can pose as it, take the agent's token and"
                    + " send requests to its target", "an SSLContext that trusts the relay's CA"));
        }
        openBackends(b, out);
        tokens(b, out);
        StickyCookie sticky = StickyCookie.find(b.filtersSource);
        if (sticky != null && sticky.isSharedByAllClients()) {
            out.add(new Warning("stickycookie_shared", "each client acts with the logins of every other, by the cookies all"
                    + " share", "leave out --stickycookie-shared, and use --proxy-auth-file to tell users apart"));
        }
        if (b.chainedProxyHealthCheck != null && b.chainedProxyHealthCheck.toDirect()) {
            out.add(new Warning("chained_proxy_health_check", "whoever can take the health check's targets down sends every"
                    + " request past the chained proxies, where the route has a direct connection as its last resort",
                    "leave out to_direct=true"));
        }
        ExternalAuthorization authorization = ExternalAuthorization.find(b.filtersSource);
        if (authorization != null && authorization.failureModeAllow()) {
            out.add(new Warning("ext_authz_failure_mode_allow", "requests pass unchecked while the authorization service fails,"
                    + " which a client may be able to bring about", "leave out --ext-authz-failure-mode-allow"));
        }
        if (b.hookFailureModeAllow) {
            out.add(new Warning("hook_failure_mode_allow", "WebSocket frames and messages, HTTP/2 and HTTP/3 frames, and the bytes"
                    + " of TCP, UDP and QUIC flows pass unjudged when the hook that is to judge them fails, runs out of its time or"
                    + " cannot read them, and HTTPS is tunnelled unseen when the decision to intercept it fails, and a client can"
                    + " make most hooks fail", "leave out --hook-failure-mode-allow"));
        }
        if (DefaultHttpProxyServer.cachesForOneUser(b)) {
            out.add(new Warning("cache_single_user", "every client of this proxy gets what its cache keeps, pages behind a login"
                    + " or a cookie among it", "leave out --cache-single-user (HttpCache.Builder.shared(false))"));
        }
        if (any(b.filtersSource, s -> s instanceof FaultInjection f && f.headerControl())) {
            out.add(new Warning("fault_header_control", "any client can have its requests held or failed with a header, and hold"
                    + " many at once", "leave out --fault-header-control"));
        }
        List<String> oldTls = b.tlsProtocols.stream().filter(p -> !p.equals("TLSv1.2") && !p.equals("TLSv1.3")).toList();
        if (!oldTls.isEmpty()) {
            out.add(new Warning("tls_protocols", "connections with " + String.join(", ", oldTls) + ", whose known weaknesses let"
                    + " somebody on the way attack them", "--tls-protocols TLSv1.3,TLSv1.2"));
        }
        if (b.tlsHandshakeTimeout.isZero() && (b.sslContextSource != null || b.mitmManager != null || b.relay != null
                || b.transparent || b.socksServer || b.socksDetection)) {
            out.add(new Warning("tls_handshake_timeout", "a client can hold a connection for good by not finishing its TLS"
                    + " or SOCKS handshake", "--tls-handshake-timeout 10000"));
        }
        if (b.proxyAuthenticator != null && b.reloadLoginTimeout.compareTo(RELOAD_LOGIN_TIMEOUT) > 0) {
            out.add(new Warning("reload_login_timeout", "a user whose login was taken away keeps what is open for up to "
                    + b.reloadLoginTimeout.toSeconds() + " seconds after a reload, while the authenticator does not answer",
                    "--reload-login-timeout 10000"));
        }
        if (b.idleConnectionTimeout.isZero()) {
            out.add(new Warning("idle_connection_timeout", "a client can hold connections for good without sending anything",
                    "--idle-timeout 70"));
        }
        if (b.servesOwnOrigins()) paths(b, out);
        if (b.servesOwnOrigins() && b.forwardedHeaders == org.microproxy.ForwardedHeadersAction.KEEP) {
            out.add(new Warning("forwarded_headers", "any client can claim any address, scheme and host to the servers, which many"
                    + " believe in X-Forwarded-For, Forwarded and X-Real-IP", "leave out --forwarded-headers keep"));
        }
        if (b.logsQueryValues() || any(b.filtersSource, s -> s instanceof org.microproxy.extras.HttpLogger l && l.showsQueryValues()
                && !l.redactsNothing()) || b.activityTrackers.stream().anyMatch(t -> t instanceof org.microproxy.extras.ActivityLogger l
                        && l.showsQueryValues())) {
            out.add(new Warning("log_query_values", "whoever can read the logs or traces can use the tokens and passwords that"
                    + " clients send in URLs", "leave out --log-query-values (showQueryValues(true))"));
        }
        policies(b, out);
        connections(b, out);
        limits(b, out);
        breakers(b, out);
        looseServers(b, out);
        return out;
    }

    /** Passwords and tokens that somebody on the way can read, off this machine. */
    private static void clearText(DefaultHttpProxyServerBootstrap b, InetSocketAddress listens, InetSocketAddress adminListens,
            List<Warning> out) {
        boolean users = b.relay != null && b.relay.userAuthenticator() != null;
        InetSocketAddress address = b.listenAddress();
        if ((b.proxyAuthenticator != null || users) && b.sslContextSource == null && !AdminServer.isLoopback(address)) {
            String setting = users ? "tunnel_user_auth" : "proxy_auth_file";
            out.add(new Warning(setting + " in clear text", setting, "whoever is on the way to "
                    + AdminServer.hostPort(listens != null ? listens : address) + " can read the clients' passwords, and use them, as"
                    + " the listener has no TLS", "--listener-cert and --listener-key (withSslContextSource)"));
        }
        if (b.adminAddress != null && b.adminToken != null && !AdminServer.isLoopback(b.adminAddress)) {
            out.add(new Warning("admin_token", "whoever is on the way to "
                    + AdminServer.hostPort(adminListens != null ? adminListens : b.adminAddress) + " can read the admin token, and stop"
                    + " or drain the proxy with it, as the admin listener has no TLS",
                    "a loopback --admin-address, reached through an SSH tunnel or a server with TLS"));
        }
    }

    /** So many times the default is no limit any more. */
    private static final int NONE = 64;

    /** Limits that were set so high, or timeouts so long, that they hold nobody back. */
    private static void limits(DefaultHttpProxyServerBootstrap b, List<Warning> out) {
        // (Any proxy holds bodies: for a retry, if for no filter.)
        if (b.maxHeldBodyBytes == 0 || b.maxHeldBodyBytes >= Runtime.getRuntime().maxMemory()) {
            out.add(new Warning("max_held_body_bytes", "clients and servers can use up the proxy's memory with bodies that it holds"
                    + " whole, many at once or small ones that decompress to large ones", "leave out --max-held-body-bytes: by"
                    + " default all of them together may take a quarter of the heap"));
        }
        if (b.connectTimeoutMs == 0) {
            out.add(new Warning("connect_timeout", "a client can hold as many requests as it likes for minutes, with servers that do"
                    + " not answer", "--connect-timeout " + DefaultHttpProxyServerBootstrap.CONNECT_TIMEOUT_MILLIS));
        }
        long head = 0;
        for (int version = 1; version <= 3; version++) {
            if (on(b, version)) head = Math.max(head, DefaultHttpProxyServer.requestHeadBytes(b, version));
        }
        if (head > MAX_HEAD_BYTES) {
            out.add(new Warning("max_request_headers_kb", "a request may have " + (head >> 10) + " KB of header fields, which the"
                    + " proxy holds in memory before anything judges it", "--max-request-headers-kb of 1024 at most, and as much for"
                    + " withMaxHeaderSize, withMaxInitialLineLength and the header limits of Http2Options and Http3Options"));
        }
        org.microproxy.Http2Options h2 = b.http2Options;
        if (on(b, 2)) {
            none(out, "http2_max_concurrent_streams", "a client can run any number of requests at once on one connection",
                    "--http2-max-streams 100", "streams", h2.maxConcurrentStreams(), 100);
            double a = windows(h2.rateWindow());
            none(out, "Http2Options", "a client can fill the proxy's memory with one connection, or keep it busy with frames that cost"
                    + " it more than the client", "its defaults", "initialWindowSize", h2.initialWindowSize(), 256 * 1024,
                    "connectionWindowSize", h2.connectionWindowSize(), 1024 * 1024, "maxRapidResets", h2.maxRapidResets() * a, 100,
                    "maxPings", h2.maxPings() * a, 100, "maxSettings", h2.maxSettings() * a, 100, "maxResets", h2.maxResets() * a, 1000,
                    "maxWindowUpdates", h2.maxWindowUpdates() * a, 10_000, "maxEmptyFrames", h2.maxEmptyFrames() * a, 1000);
        }
        org.microproxy.Http3Options h3 = b.http3Options;
        List<Object> limits = new ArrayList<>();
        if (on(b, 3)) {
            none(out, "http3_max_concurrent_streams", "a client can run any number of requests at once on one connection",
                    "--http3-max-streams 100", "streams", h3.maxConcurrentStreams(), 100);
            double a = windows(h3.rateWindow());
            limits.addAll(List.of("streamReceiveWindow", h3.streamReceiveWindow(), 256 * 1024, "connectionReceiveWindow",
                    h3.connectionReceiveWindow(), 1024 * 1024, "maxUnknownFrames", h3.maxUnknownFrames() * a, 1000));
            limits.addAll(List.of("maxUnknownStreams", h3.maxUnknownStreams() * a, 100, "maxRapidResets", h3.maxRapidResets() * a, 100));
        }
        if (b.transparentQuicPort >= 0) {
            limits.addAll(List.of("transparentMaxPending", h3.transparentMaxPending(), 1024, "transparentMaxPendingPerSource",
                    h3.transparentMaxPendingPerSource(), 32, "transparentMaxRelayFlows", h3.transparentMaxRelayFlows(), 4096));
            limits.addAll(List.of("transparentMaxRelayFlowsPerSource", h3.transparentMaxRelayFlowsPerSource(), 256,
                    "transparentMaxBufferedBytes", h3.transparentMaxBufferedBytes(), 8 << 20));
        }
        none(out, "Http3Options", "clients can fill the proxy's memory, or keep it busy with frames and flows that cost it more than"
                + " them", "its defaults", limits.toArray());
        if (b.connectUdp) {
            none(out, "masque_max_udp_flows", "clients can open any number of UDP flows, each with a socket and memory of its own",
                    "--masque-max-udp-flows 4096", "flows", h3.connectUdpMaxFlows(), 4096, "flows of a connection",
                    h3.connectUdpMaxFlowsPerConnection(), 64, "queued datagrams", h3.connectUdpMaxQueued(), 128, "queued bytes",
                    h3.connectUdpMaxQueuedBytes(), 512 * 1024);
        }
        // (A proxy without a filter passes frames on as they come.)
        if (b.filtersSource.getClass() != org.microproxy.HttpFiltersSourceAdapter.class) {
            none(out, "withMaxWebSocketFrameBufferSize", "a client or server can fill the proxy's memory with one WebSocket frame, where a"
                    + " filter reads them", "its default, 1 MiB", "bytes", b.maxWebSocketFrameBufferSize, 1 << 20);
            none(out, "withMaxWebSocketMessageSize", "a client or server can fill the proxy's memory with one WebSocket message, also with a"
                    + " small one that inflates, where a filter reads them", "its default, 16 MiB", "bytes", b.maxWebSocketMessageSize, 16 << 20);
        }
        if (b.requestDecompression != null) {
            none(out, "decompress_requests_max_bytes", "a small body may decompress to more than the proxy has memory for",
                    "leave out --decompress-requests-max-bytes", "bytes", b.requestDecompression.maxDecompressedBytes(),
                    org.microproxy.RequestDecompression.DEFAULT_MAX_DECOMPRESSED_BYTES);
        }
        if (b.relay != null) {
            none(out, "RelayOptions.maxUpgradeAttemptsPerAddress", "whoever guesses agents' tokens is not slowed down", "its default, 10",
                    "attempts", b.relay.maxUpgradeAttemptsPerAddress(), 10);
        }
    }

    /** The largest request head that is still a limit: 64 times the default. */
    private static final int MAX_HEAD_BYTES = 1 << 20;

    /** How often the window that frames are counted in fits into the default one: a short one lets as many through as a high limit. */
    private static double windows(java.time.Duration window) {
        return 10_000_000_000.0 / Math.max(1, window.toNanos());
    }

    /** One line for a setting's limits, given as name, value and default, that names those which are none. */
    private static void none(List<Warning> out, String setting, String allows, String restore, Object... limits) {
        List<String> high = new ArrayList<>();
        for (int i = 0; i < limits.length; i += 3) {
            if (((Number) limits[i + 1]).doubleValue() >= NONE * ((Number) limits[i + 2]).doubleValue()) high.add((String) limits[i]);
        }
        if (!high.isEmpty()) out.add(new Warning(setting, allows + " (no limit: " + String.join(", ", high) + ")", restore));
    }

    /** Thresholds said to be unlimited, for a named server or where others have limits; breakers never configured are off, too. */
    private static void breakers(DefaultHttpProxyServerBootstrap b, List<Warning> out) {
        org.microproxy.CircuitBreakers c = b.circuitBreakers;
        if (!b.circuitBreakersGiven) return;
        List<String> without = new ArrayList<>();
        boolean named = !c.hosts().isEmpty() || !c.chainedProxies().isEmpty() || !c.clusters().isEmpty();
        // (With breakers for named ones alone, those of all others were left off.)
        if (unlimited(c.thresholds()) && !(named && c.thresholds().isUnlimited())) without.add("all servers");
        c.hosts().forEach((name, t) -> { if (unlimited(t)) without.add(name); });
        c.chainedProxies().forEach((name, t) -> { if (unlimited(t)) without.add(name); });
        c.clusters().forEach((name, t) -> { if (unlimited(t)) without.add("the cluster " + name); });
        if (without.isEmpty()) return;
        String names = String.join(", ", without.subList(0, Math.min(without.size(), NAMES)));
        out.add(new Warning("circuit_breakers", "requests to a server that is slow or down can take all of the proxy's connections and"
                + " memory (without a limit: " + names + ")", "--circuit-breakers with numbers for every threshold"));
    }

    private static boolean unlimited(org.microproxy.CircuitBreakers.Thresholds t) {
        int none = org.microproxy.CircuitBreakers.UNLIMITED;
        return t.maxConnections() == none || t.maxPendingRequests() == none || t.maxRequests() == none || t.maxRetries() == none;
    }

    /** The limits on client connections that were taken away. */
    private static void connections(DefaultHttpProxyServerBootstrap b, List<Warning> out) {
        if (b.globalDownstreamMaxConnections == 0) {
            out.add(new Warning("global_downstream_max_connections", "clients can use up the proxy's memory and file descriptors"
                    + " with connections", "leave out --global-downstream-max-connections 0: by default the limit comes from the"
                    + " heap and the file descriptors"));
        }
        if (b.maxConnectionsPerClient == 0) {
            out.add(new Warning("max_connections_per_client", "one client can take every connection there is room for",
                    "leave out --max-connections-per-client 0: by default each client has a share"));
        }
        if (trustsTheInternet(b.sharedClientAddresses)) {
            out.add(new Warning("shared_client_addresses", "about nobody has a limit of its own, so that one client can take every"
                    + " connection there is room for", "--shared-client-addresses with only the addresses that many clients share"));
        }
    }

    /** The rules for servers by name that also find one that somebody else can name. */
    private static void looseServers(DefaultHttpProxyServerBootstrap b, List<Warning> out) {
        List<LooseServerRules.Loose> loose = new ArrayList<>(LooseServerRules.of(b.filtersSource));
        if (intercepts(b)) loose.addAll(LooseServerRules.ofIgnoredHosts(b.ignoreHosts));
        if (opensTunnels(b)) loose.addAll(LooseServerRules.ofTcpHosts("tcp_hosts", b.tcpHosts));
        if (interceptsQuic(b)) loose.addAll(LooseServerRules.ofTcpHosts("quic_hosts", b.quicHosts));
        // (The same rule given twice is one.)
        for (LooseServerRules.Loose l : new java.util.LinkedHashSet<>(loose)) {
            out.add(new Warning(l.setting() + " " + l.allows(), l.setting(), l.allows(), l.restore()));
        }
    }

    /** Whether a client can speak HTTP major version {@code version} to a proxy with these settings. */
    private static boolean on(DefaultHttpProxyServerBootstrap b, int version) {
        return switch (version) {
            // (Without TLS, HTTP/2 alone leaves it to what a client says inside a tunnel that is opened, and to agents.)
            case 1 -> !b.http2CleartextOnly || intercepts(b) || b.relay != null && b.relay.invertingProxy() != null;
            // (An agent's relay speaks HTTP/2 to it. Elsewhere it takes TLS that ends here, or the option for it without.)
            case 2 -> b.http2Cleartext || b.http2CleartextOnly || b.agent != null
                    || b.offersHttp2() && (b.sslContextSource != null || intercepts(b)
                            || b.relay != null && b.relay.invertingProxy() != null);
            default -> b.http3 || interceptsQuic(b);
        };
    }

    private static boolean intercepts(DefaultHttpProxyServerBootstrap b) {
        return b.mitmManager != null && b.relay == null;
    }

    /** Whether QUIC on its way to a server is opened, and HTTP/3 spoken to its client; else it is relayed unread. */
    private static boolean interceptsQuic(DefaultHttpProxyServerBootstrap b) {
        return (b.transparentQuicPort >= 0 || b.connectUdp && b.http3Options.connectUdpInterceptQuic())
                && b.mitmManager instanceof CertificateAuthorityMitmManager;
    }

    /** Whether clients name the servers they are taken to, with CONNECT or as SOCKS and transparent clients do. */
    private static boolean opensTunnels(DefaultHttpProxyServerBootstrap b) {
        return !b.servesOwnOrigins() && b.agent == null;
    }

    /** A relay's backends that nothing says are public, but that anyone may use. */
    private static void openBackends(DefaultHttpProxyServerBootstrap b, List<Warning> out) {
        if (b.relay == null || b.relay.userAuthenticator() != null || b.proxyAuthenticator != null) return;
        List<String> open = b.relay.knownBackends().stream().filter(n -> !b.relay.backendAccess().containsKey(n)).sorted().toList();
        if (open.isEmpty() && !b.relay.backendAccess().isEmpty()) return;
        String names = open.isEmpty() ? "all its backends" : "the backends " + String.join(", ", open.subList(0, Math.min(open.size(), NAMES)))
                + (open.size() > NAMES ? " and " + (open.size() - NAMES) + " more" : "");
        out.add(new Warning("tunnel_user_auth", "whoever can reach the relay can use " + names + " without a login",
                "--tunnel-user-auth <file>; for those that are meant for anyone, say so with --tunnel-backend-access"
                        + " <backend>=public"));
    }

    /** A reverse proxy's or relay's, in front of servers and rules of the operator's. */
    private static void paths(DefaultHttpProxyServerBootstrap b, List<Warning> out) {
        if (!b.normalizesPath()) {
            out.add(new Warning("normalize_path", "a rule or route on /admin is passed with /a/../admin or /%61dmin",
                    "--normalize-path (normalize_path=true, withNormalizePath(true))"));
        }
        if (!b.mergesSlashes()) {
            out.add(new Warning("merge_slashes", "a rule or route on /admin is passed with //admin",
                    "--merge-slashes (merge_slashes=true, withMergeSlashes(true))"));
        }
        if (b.escapedSlashes() == PathWithEscapedSlashesAction.KEEP_UNCHANGED) {
            out.add(new Warning("path_with_escaped_slashes_action", "a rule or route on /admin/ is passed with /admin%2F, if"
                    + " the server takes that for a slash", "--path-with-escaped-slashes reject"));
        }
    }

    /** Where clouds serve instance metadata and the credentials of machines and containers. */
    private static final List<InetAddress> METADATA = addresses("169.254.169.254", "169.254.170.2", "168.63.129.16",
            "100.100.100.200", "192.0.0.192", "fe80::a9fe:a9fe", "fd00:ec2::254", "fd20:ce::254", "fd00:c1::a9fe:a9fe");
    private static List<InetAddress> addresses(String... literals) {
        List<InetAddress> out = new ArrayList<>();
        for (String literal : literals) out.add(ClientAddresses.literal(literal));
        return List.copyOf(out);
    }

    /** Whether {@code sources} trust about anybody: half of all addresses of one kind, however their blocks are written. */
    static boolean trustsTheInternet(ProxyProtocol.TrustedSources sources) {
        return sources.halfOfTheInternet();
    }

    /** Whether {@code ports}, as a policy describes them, are most of all. */
    private static boolean mostPorts(List<String> ports) {
        int n = 0;
        for (String p : ports) {
            if (p.equals("*")) return true;
            int dash = p.indexOf('-');
            n += dash < 0 ? 1 : Integer.parseInt(p.substring(dash + 1)) - Integer.parseInt(p.substring(0, dash)) + 1;
        }
        return n > 32_768;
    }

    /** Limits and checks that are configured and do not hold, and ways round the proxy. */
    private static void opened(DefaultHttpProxyServerBootstrap b, List<Warning> out) {
        if (trustsTheInternet(b.trustedProxies)) {
            out.add(new Warning("trusted_proxies", "any client can claim any address in " + (b.trustedProxyHeader
                    == ClientAddresses.Header.FORWARDED ? "Forwarded" : "X-Forwarded-For") + ", which limits, logs, credential"
                    + " bindings and rules then believe", "--trusted-proxies with the load balancers' addresses alone"));
        }
        if (any(b.filtersSource, s -> s instanceof LocalRateLimiter limiter && limiter.shadow())) {
            out.add(new Warning("local_rate_limit_shadow", "the rate limit only counts, and holds nobody back",
                    "leave out --local-rate-limit-shadow"));
        }
        if (b.halfClosedClients && on(b, 1)) {
            out.add(new Warning("half_closed_clients", "a client that is gone, or says so, keeps its request and a server's connection"
                    + " until the server answers or the idle timeout ends it", "leave out --half-closed-clients"));
        }
        if (b.sharedServerConnectionPool) {
            out.add(new Warning("use_shared_server_connection_pool", "a client acts as another at servers that log in the connection and"
                    + " not each request (NTLM, Negotiate), as it gets connections that others logged in on",
                    "leave out --shared-pool where clients use such servers"));
        }
        if (any(b.filtersSource, s -> s instanceof org.microproxy.extras.HttpLogger logger && logger.redactsNothing())) {
            out.add(new Warning("HttpLogger.redactNothing", "whoever can read the log can use the passwords, tokens and cookies in it",
                    "HttpLogger.builder() without redactNothing()"));
        }
        if (b.requestDecompression != null && b.requestDecompression.maxRatio() == 0) {
            out.add(new Warning("decompress_requests_max_ratio", "a small body may decompress to the full size limit, which"
                    + " costs the proxy much more than the client", "--decompress-requests-max-ratio 100"));
        }
        if ((b.mitmManager != null || b.transparent) && !b.stripsAltSvcH3()) {
            out.add(new Warning("strip_alt_svc_h3", "servers can lead browsers to HTTP/3 past the proxy, its filters and its"
                    + " rules", "leave out --keep-alt-svc-h3"));
        }
    }

    private static void destinations(DefaultHttpProxyServerBootstrap b, List<Warning> out) {
        DestinationPolicy p = b.destinationPolicy;
        if (p.permitsAll()) {
            // (A reverse proxy's clients choose no server, but what a filter or script makes of their requests may.)
            out.add(new Warning("allow_all_destinations", !opensTunnels(b)
                    ? "a filter or script that picks the server, or is led to one by a request, can reach internal services and"
                            + " the machine's instance metadata"
                    : "clients can reach internal services and the machine's instance metadata through the proxy", "--allow-internal <cidr or host> for what they need, instead of"
                    + " --allow-all-destinations"));
        } else if (METADATA.stream().anyMatch(a -> p.check(null, a).allowed())) {
            out.add(new Warning("allow_internal", "its blocks have an address of instance metadata in them, where clients can"
                    + " read the machine's credentials through the proxy", "--allow-internal with only the blocks they need"));
        }
        if (!opensTunnels(b)) return;
        if (mostPorts(p.connectPorts())) {
            out.add(new Warning("connect_any_port", "clients can open tunnels to any service, such as mail servers and"
                    + " databases, not only to HTTPS", "--connect-port <port> for what they need, instead of"
                    + " --connect-any-port"));
        }
        if (mostPorts(p.connectUdpPorts()) && b.connectUdp) {
            out.add(new Warning("connect_udp_any_port", "clients can send UDP to any service, such as DNS servers, not only"
                    + " HTTP/3", "--connect-udp-port <port> for what they need, instead of --connect-udp-any-port"));
        }
        if (p.connectsToIpLiterals()) {
            out.add(new Warning("connect_ip_literals", "clients can open tunnels to bare IP addresses, which rules on host"
                    + " names do not see", "leave out --connect-ip-literals"));
        }
    }

    /** The settings that differ by the clients' protocol: one line each, that names the protocols it is weak for. */
    private static void policies(DefaultHttpProxyServerBootstrap b, List<Warning> out) {
        policy(b, out, "request_head_timeout", List.of(1), p -> p.requestHeadTimeout().orElseThrow().isZero(),
                "a client can hold a connection for good by sending its request head slowly", "request_head_timeout=30000");
        policy(b, out, "stream_idle_timeout", List.of(2, 3), p -> p.streamIdleTimeout().map(java.time.Duration::isZero).orElse(false),
                "a client can hold a request for good by sending nothing more of its body", "stream_idle_timeout=300000");
        policy(b, out, "max_headers_count", List.of(1, 2, 3), p -> p.maxHeadersCount().orElseThrow() == 0,
                "a request may have any number of header fields that its size allows, which costs time and memory in the"
                        + " proxy, its filters and the servers", "max_headers_count=100");
        if (b.servesOwnOrigins()) {
            policy(b, out, "headers_with_underscores_action", List.of(1, 2, 3),
                    p -> p.headersWithUnderscoresAction().orElseThrow() == HeadersWithUnderscoresAction.ALLOW,
                    "a header such as X_User passes rules on X-User, and some servers read it as that",
                    "headers_with_underscores_action=drop_header");
        }
        if (!opensTunnels(b)) return;
        // (Without interception it is passed on unread either way.)
        if (intercepts(b)) policy(b, out, "serve_plain_http_after_connect", List.of(1, 2, 3),
                p -> !p.servePlainHttpAfterConnect().orElseThrow(),
                "a client can hide plain HTTP requests from filters and logs by sending them after a CONNECT",
                "serve_plain_http_after_connect=true");
        policy(b, out, "filter_connect_answer", List.of(1, 2, 3), p -> !p.filterConnectAnswer().orElseThrow(),
                "filters do not see the answer to a CONNECT, and cannot refuse or change it", "filter_connect_answer=true");
    }

    private static void policy(DefaultHttpProxyServerBootstrap b, List<Warning> out, String field, List<Integer> versions,
            Predicate<ProtocolPolicy> weak, String allows, String restore) {
        List<Integer> of = versions.stream().filter(v -> on(b, v) && weak.test(b.effectivePolicy(v))).toList();
        if (of.isEmpty()) return;
        String names = String.join(", ", of.stream().map(v -> v == 1 ? "HTTP/1" : "HTTP/" + v).toList());
        // (The layer of one protocol wins over the one for all, so it works wherever the weak value came from.)
        String flags = String.join(" and ", of.stream().map(v -> "--http" + v + "-policy " + restore).toList());
        out.add(new Warning(field, "from " + names + " clients, " + allows, flags));
    }

    /** Whether interception checks no server's certificate. A manager of the program's own, which may choose by server, is not asked. */
    private static boolean trustsEveryServer(DefaultHttpProxyServerBootstrap b) {
        return b.mitmManager != null && b.mitmManager.getClass() == CertificateAuthorityMitmManager.class
                && b.mitmManager instanceof CertificateAuthorityMitmManager ca
                && SslContexts.trustsAll(SslContexts.trustManagerOf(ca.serverSslContext("", 0)));
    }

    private static boolean any(HttpFiltersSource source, Predicate<HttpFiltersSource> test) {
        if (source instanceof HttpFiltersChain chain) return chain.sources().stream().anyMatch(s -> any(s, test));
        return source != null && test.test(source);
    }
}

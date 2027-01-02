package org.microproxy.impl;

import java.net.InetSocketAddress;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import org.microproxy.ActivityTracker;
import org.microproxy.FlowTracer;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * The admin listener's {@code /config_dump} and {@code /server_info}'s command line: the
 * configuration a proxy runs with, as JSON, with every secret replaced by {@value #REDACTED}: key
 * store passwords, the admin token, proxy authentication credentials (the authenticator's and
 * chained proxies'), the interception CA's private key, and reverse tunnels' tokens (a relay's
 * and an agent's) and an agent's outbound proxy credentials. Objects the proxy was given (filters,
 * trackers, resolvers, a relay's tunnel authenticator) show as their class names, never their
 * contents.
 */
final class AdminConfigDump {

    static final String REDACTED = "[redacted]";
    /** The user information of a URL: {@code //user:password@}. */
    private static final Pattern USER_INFO = Pattern.compile("//[^@/\\s]*@");
    /** Command-line options whose values are secrets. */
    private static final Pattern SECRET_OPTION = Pattern.compile("(?i).*(password|token|secret|credential).*");

    /** Command-line options whose values are the URL of a proxy. */
    private static final Pattern PROXY_OPTION = Pattern.compile("--upstream-proxy|--upstream-https-proxy|--tunnel-via"
            + "|--chained-proxy-health-check-for");

    private AdminConfigDump() {}

    /** Circuit breaker thresholds as Envoy's config dump names them, {@code "unlimited"} for no limit. */
    private static Map<String, Object> thresholds(org.microproxy.CircuitBreakers.Thresholds t) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("max_connections", limit(t.maxConnections()));
        m.put("max_pending_requests", limit(t.maxPendingRequests()));
        m.put("max_requests", limit(t.maxRequests()));
        m.put("max_retries", limit(t.maxRetries()));
        return m;
    }

    private static Object limit(int value) {
        return value == org.microproxy.CircuitBreakers.UNLIMITED ? "unlimited" : value;
    }

    /** The retry policy as Envoy's route config names its fields; null for none. */
    private static Map<String, Object> retryPolicy(org.microproxy.RetryPolicy p) {
        if (p == null) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        java.util.List<String> on = new java.util.ArrayList<>();
        for (org.microproxy.RetryPolicy.RetryOn r : p.retryOn()) on.add(r.envoyName());
        m.put("retry_on", String.join(",", on));
        m.put("num_retries", p.numRetries());
        m.put("per_try_timeout", p.perTryTimeout().map(AdminConfigDump::duration).orElse(null));
        m.put("retriable_status_codes", new java.util.ArrayList<>(p.retriableStatusCodes()));
        org.microproxy.RetryBackoff backoff = p.backoff();
        Map<String, Object> backOff = null;
        if (!backoff.isNone()) {
            backOff = new LinkedHashMap<>();
            backOff.put("base_interval", duration(backoff.initial()));
            backOff.put("max_interval", duration(backoff.max()));
            backOff.put("jitter", backoff.jittered());
        }
        m.put("retry_back_off", backOff);
        m.put("retry_non_idempotent", p.retryNonIdempotent());
        m.put("max_replay_bytes", p.maxReplayBytes());
        Map<String, Object> budget = null;
        if (p.budget().isPresent()) {
            budget = new LinkedHashMap<>();
            budget.put("budget_percent", p.budget().get().percent());
            budget.put("min_retry_concurrency", p.budget().get().minRetryConcurrency());
        }
        m.put("retry_budget", budget);
        return m;
    }

    /** Outlier detection as Envoy's cluster config names its fields; null for none. */
    private static Map<String, Object> outlierDetection(org.microproxy.OutlierDetection d) {
        if (d == null) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("consecutive_5xx", d.consecutive5xx());
        m.put("consecutive_gateway_failure", d.consecutiveGatewayFailure());
        m.put("enforcing_consecutive_5xx", d.enforcingConsecutive5xx());
        m.put("enforcing_consecutive_gateway_failure", d.enforcingConsecutiveGatewayFailure());
        m.put("interval", duration(d.interval()));
        m.put("base_ejection_time", duration(d.baseEjectionTime()));
        m.put("max_ejection_time", duration(d.maxEjectionTime()));
        m.put("max_ejection_percent", d.maxEjectionPercent());
        m.put("always_eject_one_host", d.alwaysEjectOneHost());
        m.put("success_rate_minimum_hosts", d.successRateMinimumHosts());
        m.put("success_rate_request_volume", d.successRateRequestVolume());
        m.put("success_rate_stdev_factor", d.successRateStdevFactor());
        m.put("enforcing_success_rate", d.enforcingSuccessRate());
        m.put("failure_percentage_threshold", d.failurePercentageThreshold());
        m.put("failure_percentage_minimum_hosts", d.failurePercentageMinimumHosts());
        m.put("failure_percentage_request_volume", d.failurePercentageRequestVolume());
        m.put("enforcing_failure_percentage", d.enforcingFailurePercentage());
        return m;
    }

    /** {@code s} without the user information of the URLs in it. */
    static String redactUrls(String s) {
        return s == null ? null : USER_INFO.matcher(s).replaceAll("//" + REDACTED + "@");
    }

    /** The routes, as {@code withReverseRoutes} gave them, and their clusters. */
    private static Map<String, Object> routes(org.microproxy.ReverseRoutes routes) {
        List<Object> clusters = new java.util.ArrayList<>();
        for (org.microproxy.UpstreamCluster c : routes.clusters()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", c.name());
            m.put("scheme", c.scheme());
            m.put("load_balancing", c.loadBalancing().name().toLowerCase(java.util.Locale.ROOT));
            if (c.loadBalancing() == org.microproxy.UpstreamCluster.LoadBalancing.RING_HASH) {
                // (Envoy's ring_hash_lb_config, with xxHash, its default.)
                m.put("ring_hash_lb_config", Map.of("minimum_ring_size", c.minimumRingSize(), "maximum_ring_size",
                        c.maximumRingSize(), "hash_function", "xx_hash"));
            } else if (c.loadBalancing() == org.microproxy.UpstreamCluster.LoadBalancing.MAGLEV) {
                m.put("maglev_lb_config", Map.of("table_size", c.maglevTableSize()));
            }
            m.put("discovery", c.discovery().name().toLowerCase(java.util.Locale.ROOT));
            if (c.discovery() == org.microproxy.UpstreamCluster.Discovery.STRICT_DNS) {
                m.put("dns_refresh_ms", c.dnsRefresh().toMillis());
                m.put("dns_family", c.dnsFamily().name().toLowerCase(java.util.Locale.ROOT));
            }
            org.microproxy.UpstreamCluster.HealthCheck check = c.healthCheck();
            if (check != null) {
                // (Envoy's names, in milliseconds where Envoy's are durations.)
                Map<String, Object> h = new LinkedHashMap<>();
                h.put("type", check.type().name().toLowerCase(java.util.Locale.ROOT));
                if (check.path() != null) h.put("path", check.path());
                if (check.host() != null) h.put("host", check.host());
                if (check.sni() != null) h.put("sni", check.sni());
                if (check.serviceName() != null) h.put("service_name", check.serviceName());
                if (check.authority() != null) h.put("authority", check.authority());
                if (!check.expectedStatuses().isEmpty()) {
                    h.put("expected_statuses", check.expectedStatuses().stream().map(Object::toString).toList());
                }
                if (check.send() != null) h.put("send", java.util.HexFormat.of().formatHex(check.send()));
                if (!check.receive().isEmpty()) {
                    h.put("receive", check.receive().stream().map(java.util.HexFormat.of()::formatHex).toList());
                }
                h.put("interval_ms", check.interval().toMillis());
                h.put("timeout_ms", check.timeout().toMillis());
                h.put("unhealthy_threshold", check.unhealthyThreshold());
                h.put("healthy_threshold", check.healthyThreshold());
                h.put("successful_active_health_check_uneject_host", check.uneject());
                m.put("health_check", h);
                m.put("healthy_panic_threshold", c.healthyPanicThreshold());
            }
            List<Object> endpoints = new java.util.ArrayList<>();
            for (org.microproxy.UpstreamCluster.Endpoint e : c.endpoints()) {
                Map<String, Object> endpoint = new LinkedHashMap<>();
                endpoint.put("address", e.hostAndPort());
                endpoint.put("weight", e.weight());
                endpoints.add(endpoint);
            }
            m.put("endpoints", endpoints);
            clusters.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("routes", routes.routes().stream().map(Object::toString).toList());
        out.put("clusters", clusters);
        return out;
    }

    /** {@return {@code server}'s configuration, as Envoy's {@code /config_dump} gives its own: a list of typed parts} */
    static Map<String, Object> dump(DefaultHttpProxyServer server, InetSocketAddress adminAddress) {
        LiveSettings live = server.live();
        DefaultHttpProxyServerBootstrap b = live.config;
        Map<String, Object> boot = new LinkedHashMap<>();
        boot.put("name", b.name);
        boot.put("security_warnings", SecurityWarnings.list(server).stream().map(SecurityWarnings.Warning::dump).toList());
        boot.put("version", server.version());
        ConfigReloader.Result last = server.configReloader == null ? null : server.configReloader.last();
        if (last != null) boot.put("last_reload", ConfigReloader.described(last));
        // (True: the files say something else than what runs, for the reason the last reload has.)
        if (server.configReloader != null) boot.put("reload_pending", server.configReloader.pending());
        if (!server.notDone().isEmpty()) boot.put("reload_incomplete", server.notDone());
        boot.put("address", AdminServer.hostPort(server.getListenAddress()));
        boot.put("mode", b.relay != null ? "relay" : b.agent != null ? "agent"
                : b.reverseProxy != null || b.reverseRoutes != null ? "reverse" : b.socksServer ? "socks5" : b.transparent ? "transparent" : "regular");
        boot.put("reverse_proxy", b.reverseProxy == null ? null : b.reverseProxy.toString());
        if (b.reverseRoutes != null) boot.put("reverse_routes", routes(b.reverseRoutes));
        if (!b.jwtProviders.isEmpty()) {
            // (Without a URL's query, which may hold a secret.)
            boot.put("jwt_providers", b.jwtProviders.stream()
                    .map(p -> p.toString().replaceAll("(remote_jwks:[^ ?]*)\\?\\S*", "$1?" + REDACTED)).toList());
            boot.put("jwt_bypass_cors_preflight", b.jwtBypassCorsPreflight);
        }
        boot.put("keep_host_header", b.keepHostHeader);
        Map<String, Object> pathNormalization = new LinkedHashMap<>();
        pathNormalization.put("normalize_path", b.normalizesPath());
        pathNormalization.put("merge_slashes", b.mergesSlashes());
        pathNormalization.put("path_with_escaped_slashes_action", b.escapedSlashes().shortName());
        boot.put("path_normalization", pathNormalization);
        boot.put("allow_open_proxy", b.allowOpenProxy);
        boot.put("transparent", b.transparent);
        boot.put("transparent_tls_port", b.transparentTlsPort);
        boot.put("transparent_quic_port", b.transparentQuicPort < 0 ? null : b.transparentQuicPort);
        boot.put("socks", Map.of("server", b.socksServer, "detection", b.socksDetection));
        Map<String, Object> hosts = new LinkedHashMap<>();
        hosts.put("ignore", b.ignoreHosts);
        hosts.put("allow", b.allowHosts);
        hosts.put("tcp", b.tcpHosts);
        hosts.put("quic", b.quicHosts);
        boot.put("hosts", hosts);
        Map<String, Object> timeouts = new LinkedHashMap<>();
        timeouts.put("idle_connection", duration(server.getIdleConnectionTimeout()));
        timeouts.put("connect", duration(Duration.ofMillis(server.getConnectTimeout())));
        timeouts.put("request_head", duration(live.policy(1).requestHeadTimeout()));
        // Epic #93's, as HTTP/1 clients have them (protocol_policies has each protocol's), but for
        // stream_idle, which HTTP/1 ignores: HTTP/2's (null: the idle connection timeout applies).
        EffectivePolicy http1 = live.policy(1);
        timeouts.put("request", duration(http1.requestTimeout()));
        timeouts.put("stream_idle", duration(live.policy(2).streamIdleTimeout()));
        timeouts.put("max_stream_duration", duration(http1.maxStreamDuration()));
        timeouts.put("max_connection_duration", duration(http1.maxConnectionDuration()));
        timeouts.put("drain", duration(http1.drainTimeout()));
        timeouts.put("tls_handshake", duration(b.tlsHandshakeTimeout));
        boot.put("timeouts", timeouts);
        boot.put("happy_eyeballs", Map.of("enabled", b.happyEyeballs, "delay", duration(b.happyEyeballsDelay)));
        Map<String, Object> socketBuffers = new LinkedHashMap<>();
        socketBuffers.put("upstream_receive", b.socketBuffers.upstreamReceive());
        socketBuffers.put("upstream_send", b.socketBuffers.upstreamSend());
        socketBuffers.put("client_receive", b.socketBuffers.clientReceive());
        socketBuffers.put("client_send", b.socketBuffers.clientSend());
        boot.put("socket_buffers", socketBuffers);
        boot.put("tls_protocols", b.tlsProtocols);
        boot.put("tls_retry_without_sni", b.retriesTlsWithoutSni());
        Map<String, Object> policies = new LinkedHashMap<>();
        for (int version = 1; version <= 3; version++) {
            org.microproxy.ProtocolPolicy p = b.effectivePolicy(version);
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("resolve_before_proxy_to_server_request", p.resolveBeforeProxyToServerRequest().orElse(null));
            fields.put("filter_connect_answer", p.filterConnectAnswer().orElse(null));
            fields.put("serve_plain_http_after_connect", p.servePlainHttpAfterConnect().orElse(null));
            fields.put("proxy_protocol_destination", p.proxyProtocolDestination()
                    .map(d -> d.name().toLowerCase(java.util.Locale.ROOT)).orElse(null));
            fields.put("tls_retry_without_sni", p.tlsRetryWithoutSni().orElse(null));
            fields.put("request_head_timeout", p.requestHeadTimeout().map(AdminConfigDump::duration).orElse(null));
            fields.put("generated_responses", p.generatedResponses().map(v -> v.name().toLowerCase(java.util.Locale.ROOT)).orElse(null));
            fields.put("mitm_server_handshake", p.mitmServerHandshake()
                    .map(v -> v.name().toLowerCase(java.util.Locale.ROOT)).orElse(null));
            fields.put("max_requests_per_connection", p.maxRequestsPerConnection().orElse(null));
            fields.put("max_connection_duration", p.maxConnectionDuration().map(AdminConfigDump::duration).orElse(null));
            fields.put("drain_timeout", p.drainTimeout().map(AdminConfigDump::duration).orElse(null));
            fields.put("request_timeout", p.requestTimeout().map(AdminConfigDump::duration).orElse(null));
            // null: the idle connection timeout applies.
            fields.put("stream_idle_timeout", p.streamIdleTimeout().map(AdminConfigDump::duration).orElse(null));
            fields.put("max_stream_duration", p.maxStreamDuration().map(AdminConfigDump::duration).orElse(null));
            fields.put("max_headers_count", p.maxHeadersCount().orElse(null));
            // null: the protocol's own header size limits apply.
            fields.put("max_request_headers_kb", p.maxRequestHeadersKb().orElse(null));
            fields.put("headers_with_underscores_action", p.headersWithUnderscoresAction()
                    .map(v -> v.name().toLowerCase(java.util.Locale.ROOT)).orElse(null));
            if (version == 1) fields.put("allow_chunked_length", p.allowChunkedLength().orElse(false));
            policies.put("http" + version, fields);
        }
        boot.put("protocol_policies", policies);
        Map<String, Object> limits = new LinkedHashMap<>();
        limits.put("max_initial_line_length", b.maxInitialLineLength);
        limits.put("max_header_size", b.maxHeaderSize);
        limits.put("max_chunk_size", b.maxChunkSize);
        limits.put("max_websocket_frame_buffer_size", b.maxWebSocketFrameBufferSize);
        limits.put("max_websocket_message_size", b.maxWebSocketMessageSize);
        limits.put("global_downstream_max_connections", server.downstreamLimits.limit());
        limits.put("max_held_body_bytes", server.heldBytes.limit());
        limits.put("max_connections_per_client", server.downstreamLimits.perClientLimit());
        limits.put("downstream_connection_memory_bytes", server.downstreamLimits.limits().bytes());
        if (server.tunnel instanceof TunnelListener) {
            limits.put("max_agent_connections", server.agentLimits.limit());
        }
        boot.put("limits", limits);
        boot.put("network_interface", AdminServer.hostPort(b.localAddress));
        boot.put("proxy_alias", server.proxyAlias);
        boot.put("protected_headers", live.protectedHeaders.names());
        boot.put("allow_trace", live.allowTrace);
        org.microproxy.RequestDecompression decompression = server.requestDecompression;
        boot.put("decompress_requests", decompression != null);
        if (decompression != null) {
            boot.put("decompress_requests_max_bytes", decompression.maxDecompressedBytes());
            boot.put("decompress_requests_max_ratio", decompression.maxRatio());
            boot.put("decompress_requests_ignore_no_transform", decompression.ignoreNoTransform());
        }
        boot.put("allow_requests_to_origin_server", b.allowRequestToOriginServer);
        boot.put("allow_chunked_length", b.allowChunkedLength);
        boot.put("half_closed_clients", b.halfClosedClients);
        boot.put("originate_tls", b.tlsOrigination);
        boot.put("littleproxy_compatibility", b.littleProxyCompatibility);
        Map<String, Object> proxyProtocol = new LinkedHashMap<>();
        proxyProtocol.put("accept", b.proxyProtocolMode != org.microproxy.ProxyProtocolMode.OFF);
        proxyProtocol.put("mode", b.proxyProtocolMode.name().toLowerCase(java.util.Locale.ROOT));
        proxyProtocol.put("trusted_sources", b.proxyProtocolTrustedSources.entries());
        proxyProtocol.put("send", b.sendProxyProtocol);
        boot.put("proxy_protocol", proxyProtocol);
        boot.put("shared_client_addresses", b.sharedClientAddresses.entries());
        boot.put("trusted_proxies", b.trustedProxies.entries());
        boot.put("trusted_proxy_header", b.trustedProxyHeader.text());
        boot.put("forwarded_headers", b.forwardedHeaders.name().toLowerCase(java.util.Locale.ROOT));
        boot.put("forwarded_host", b.forwardedHost);
        boot.put("throttle", Map.of("read_bytes_per_second", server.readLimiter.rate(),
                "write_bytes_per_second", server.writeLimiter.rate()));
        Map<String, Object> pool = new LinkedHashMap<>();
        pool.put("shared", b.sharedServerConnectionPool);
        pool.put("type", b.serverConnectionPoolType.name());
        pool.put("max_connections_per_host", b.maxConnectionsPerHost);
        pool.put("max_connections", b.maxConnections);
        pool.put("idle_timeout", duration(b.poolIdleTimeout));
        pool.put("shared_mitm_connections", b.poolSharedMitmConnections);
        pool.put("per_request_in_mitm", b.poolPerRequestInMitm);
        boot.put("connection_pool", pool);
        Map<String, Object> upstreamLimits = new LinkedHashMap<>();
        upstreamLimits.put("max_requests_per_connection", b.upstreamMaxRequestsPerConnection);
        upstreamLimits.put("max_connection_duration", duration(b.upstreamMaxConnectionDuration));
        upstreamLimits.put("drain_timeout", duration(b.upstreamDrainTimeout));
        boot.put("upstream_connection_limits", upstreamLimits);
        boot.put("reload", Map.of("max_login_checks", b.reloadMaxLoginChecks, "login_timeout", duration(b.reloadLoginTimeout)));
        Map<String, Object> breakers = new LinkedHashMap<>();
        breakers.put("default", thresholds(b.circuitBreakers.thresholds()));
        Map<String, Object> hostBreakers = new LinkedHashMap<>();
        b.circuitBreakers.hosts().forEach((k, v) -> hostBreakers.put(k, thresholds(v)));
        breakers.put("hosts", hostBreakers);
        Map<String, Object> proxyBreakers = new LinkedHashMap<>();
        b.circuitBreakers.chainedProxies().forEach((k, v) -> proxyBreakers.put(k, thresholds(v)));
        breakers.put("chained_proxies", proxyBreakers);
        Map<String, Object> clusterBreakers = new LinkedHashMap<>();
        b.circuitBreakers.clusters().forEach((k, v) -> clusterBreakers.put(k, thresholds(v)));
        breakers.put("clusters", clusterBreakers);
        boot.put("circuit_breakers", breakers);
        boot.put("retry_policy", retryPolicy(b.retryPolicy));
        boot.put("outlier_detection", outlierDetection(b.outlierDetection));
        Map<String, Object> chained = null;
        if (b.chainProxyManager != null) {
            chained = new LinkedHashMap<>();
            chained.put("manager", b.chainProxyManager.getClass().getName());
            // UpstreamProxyManager says which proxies, credentials masked; a custom manager's
            // toString is its own, so only its class shows.
            if (b.chainProxyManager instanceof org.microproxy.UpstreamProxyManager) {
                chained.put("proxies", redactUrls(b.chainProxyManager.toString()).replace("***@", REDACTED + "@"));
            }
            boolean backoff = !b.chainedProxyBackoff.isNone();
            chained.put("backoff_initial", backoff ? duration(b.chainedProxyBackoff.initial()) : null);
            chained.put("backoff_max", backoff ? duration(b.chainedProxyBackoff.max()) : null);
            chained.put("backoff_jitter", backoff ? b.chainedProxyBackoff.jittered() : null);
            // "default": the connect timeout, at most 30 s.
            chained.put("backoff_budget", !backoff ? null : b.chainedProxyBackoff.isUnbudgeted() ? "unlimited"
                    : b.chainedProxyBackoff.budget().map(AdminConfigDump::duration).orElse("default"));
        }
        boot.put("chained_proxy", chained);
        boot.put("chained_proxy_health_check", b.chainedProxyHealthCheck == null ? null : b.chainedProxyHealthCheck.toString());
        boot.put("stripped_request_headers", List.copyOf(b.strippedRequestHeaders.values()));
        boot.put("strip_alt_svc_h3", b.stripsAltSvcH3());
        Map<String, Object> h2 = new LinkedHashMap<>();
        // In effect: on by default with the codec, off without it.
        h2.put("downstream", b.offersHttp2());
        h2.put("upstream", b.offersHttp2Upstream());
        h2.put("cleartext", b.http2Cleartext || b.http2CleartextOnly);
        h2.put("cleartext_only", b.http2CleartextOnly);
        h2.put("options", b.http2Options.toString());
        boot.put("http2", h2);
        Map<String, Object> h3 = new LinkedHashMap<>();
        h3.put("downstream", b.http3);
        h3.put("upstream", b.http3Upstream);
        h3.put("upstream_hosts", b.http3UpstreamHosts);
        h3.put("options", b.http3Options.toString());
        boot.put("http3", h3);
        Map<String, Object> tls = null;
        if (b.sslContextSource != null) {
            tls = new LinkedHashMap<>();
            tls.put("source", b.sslContextSource.getClass().getName());
            tls.put("authenticate_clients", b.requiresClientCertificates());
            tls.put("key_store_password", REDACTED);
            if (b.sslContextSource instanceof org.microproxy.tls.CertificateFiles files) {
                tls.put("require_sni_match", files.requiresSniMatch());
            }
            tls.putAll(ListenerCertificates.describe(b.sslContextSource));
        }
        boot.put("listener_tls", tls);
        Map<String, Object> auth = null;
        if (b.proxyAuthenticator != null) {
            auth = new LinkedHashMap<>();
            auth.put("authenticator", b.proxyAuthenticator.getClass().getName());
            auth.put("realm", b.proxyAuthenticator.getRealm());
            auth.put("credentials", REDACTED);
            // The names and what each is bound to are configuration, not secrets: the secrets are the passwords.
            Map<String, Object> bindings = new LinkedHashMap<>();
            b.proxyAuthenticator.credentials().forEach((name, binding) -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("source", binding.sources());
                m.put("upstream", binding.upstream().upstreams());
                m.put("ports", binding.upstream().hasPorts() ? binding.upstream().ports() : java.util.List.of());
                bindings.put(name, m);
            });
            auth.put("configured_credentials", bindings);
        }
        boot.put("proxy_authentication", auth);
        Map<String, Object> mitm = null;
        if (b.mitmManager != null) {
            mitm = new LinkedHashMap<>();
            mitm.put("manager", b.mitmManager.getClass().getName());
            if (b.mitmManager instanceof CertificateAuthorityMitmManager ca) {
                X509Certificate cert = ca.getCertificateAuthority().getCertificate();
                mitm.put("ca_subject", cert.getSubjectX500Principal().getName());
                mitm.put("ca_not_after", cert.getNotAfter().toInstant().toString());
                mitm.put("ca_private_key", REDACTED);
                mitm.put("ca_key_store_password", REDACTED);
            }
        }
        boot.put("mitm", mitm);
        boot.put("filters", filters(live.filtersSource));
        boot.put("filter_configs", filterConfigs(live.filtersSource));
        List<String> trackers = new ArrayList<>();
        for (ActivityTracker t : b.activityTrackers) trackers.add(t.getClass().getName());
        boot.put("activity_trackers", trackers);
        boot.put("tracer", b.tracer == FlowTracer.NOOP ? null : b.tracer.getClass().getName());
        boot.put("cache", b.httpCache == null ? null : b.httpCache.getClass().getName());
        if (b.requestMirror != null) {
            Map<String, Object> mirror = new LinkedHashMap<>();
            mirror.put("target", b.requestMirror.target());
            mirror.put("percent", b.requestMirror.percent());
            boot.put("mirror", mirror);
        } else {
            boot.put("mirror", null);
        }
        boot.put("server_resolver", b.serverResolver.getClass().getName());
        Map<String, Object> destinations = new LinkedHashMap<>();
        destinations.put("permit_all", b.destinationPolicy.permitsAll());
        destinations.put("allowed_cidrs", b.destinationPolicy.allowedCidrs());
        destinations.put("allowed_hosts", b.destinationPolicy.allowedHosts());
        destinations.put("denied_cidrs", b.destinationPolicy.deniedCidrs());
        destinations.put("denied_hosts", b.destinationPolicy.deniedHosts());
        destinations.put("connect_ports", b.destinationPolicy.connectPorts());
        destinations.put("connect_udp_ports", b.destinationPolicy.connectUdpPorts());
        destinations.put("connect_ip_literals", b.destinationPolicy.connectsToIpLiterals());
        boot.put("destination_policy", destinations);
        Map<String, Object> hooks = new LinkedHashMap<>();
        hooks.put("frame", className(b.frameInterceptor));
        hooks.put("tcp", className(b.tcpInterceptor));
        hooks.put("udp", className(b.udpInterceptor));
        hooks.put("quic", className(b.quicInterceptor));
        hooks.put("failure_mode_allow", b.hookFailureModeAllow);
        boot.put("interceptors", hooks);
        StatsRegistry registry = server.stats.registry;
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("enabled", registry.enabled());
        stats.put("prefix", registry.prefix());
        stats.put("max_clusters", registry.maxClusters());
        stats.put("cluster_overflow", registry.clusterOverflow().name());
        stats.put("per_host_clusters", registry.perHostClusters());
        boot.put("stats", stats);
        boot.put("drain", Map.of("time", duration(b.drainTime), "strategy", b.drainStrategy.name().toLowerCase(Locale.ROOT)));
        Map<String, Object> health = new LinkedHashMap<>();
        health.put("path", b.healthCheckPath);
        health.put("pass_through", b.healthCheckPassThrough);
        boot.put("health_check", health);
        boot.put("overload_manager", server.overload.configDump());
        boot.put("relay", relay(server));
        boot.put("agent", agent(b.agent));

        Map<String, Object> admin = new LinkedHashMap<>();
        admin.put("address", AdminServer.hostPort(adminAddress));
        admin.put("token", b.adminToken == null ? null : REDACTED);
        admin.put("insecure", b.adminInsecure);

        Map<String, Object> bootstrapPart = new LinkedHashMap<>();
        bootstrapPart.put("@type", "type.microproxy/BootstrapConfigDump");
        bootstrapPart.put("bootstrap", boot);
        Map<String, Object> adminPart = new LinkedHashMap<>();
        adminPart.put("@type", "type.microproxy/AdminConfigDump");
        adminPart.put("admin", admin);
        Map<String, Object> commandLinePart = new LinkedHashMap<>();
        commandLinePart.put("@type", "type.microproxy/CommandLineConfigDump");
        commandLinePart.put("command_line_options", commandLine(b.commandLineOptions));
        return Map.of("configs", List.of(bootstrapPart, adminPart, commandLinePart));
    }

    /**
     * A relay's reverse-tunnel settings ({@code withRelay}), or null for a proxy that is no relay:
     * its authenticator by class name only (a {@link org.microproxy.TunnelTokens}' tokens {@value
     * #REDACTED}), its agents' CAs by subject.
     */
    private static Map<String, Object> relay(DefaultHttpProxyServer server) {
        org.microproxy.RelayOptions r = server.config.relay;
        if (r == null) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("tunnel_port", r.tunnelPort());
        m.put("same_listener", r.sameListener());
        InetSocketAddress bound = server.tunnel instanceof TunnelListener t ? t.address() : null;
        m.put("tunnel_address", AdminServer.hostPort(bound));
        m.put("tunnel_path", r.tunnelPath());
        m.put("tls", r.tls() != null ? r.tls().getClass().getName() : "listener");
        m.put("authenticator", className(r.authenticator()));
        m.put("tokens", r.authenticator() instanceof org.microproxy.TunnelTokens ? REDACTED : null);
        m.put("agent_trust", r.agentTrust().stream().map(c -> c.getSubjectX500Principal().getName()).toList());
        m.put("agent_certificate_required", r.agentCertificateRequired());
        m.put("default_backend", r.defaultBackend());
        m.put("routes", r.routes().stream().map(Object::toString).toList());
        m.put("backends", r.backends().stream().sorted().toList());
        m.put("user_authenticator", className(r.userAuthenticator()));
        Map<String, String> access = new LinkedHashMap<>();
        r.backendAccess().entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .forEach(e -> access.put(e.getKey(), e.getValue().toString()));
        m.put("backend_access", access);
        Map<String, List<String>> hashPolicies = new java.util.TreeMap<>();
        r.backendHashPolicies().forEach((b, p) -> hashPolicies.put(b, p.stream().map(Object::toString).toList()));
        m.put("hash_policies", hashPolicies);
        m.put("keepalive_interval", duration(r.keepaliveInterval()));
        m.put("ping_ack_timeout", duration(r.pingAckTimeout()));
        m.put("max_upgrade_attempts_per_address", r.maxUpgradeAttemptsPerAddress());
        m.put("max_tunnels_per_backend", r.maxTunnelsPerBackend() == 0 ? null : r.maxTunnelsPerBackend());
        // (What is enforced for each known backend, whichever setting it comes from; null for no limit.)
        Map<String, Integer> maxTunnels = new java.util.TreeMap<>();
        r.knownBackends().forEach(b -> maxTunnels.put(b, r.maxTunnels(b) == 0 ? null : r.maxTunnels(b)));
        m.put("backend_max_tunnels", maxTunnels);
        m.put("max_tunnels_per_agent", r.maxTunnelsPerAgent() == 0 ? null : r.maxTunnelsPerAgent());
        m.put("allow_plaintext_for_tests", r.allowPlaintextForTests());
        org.microproxy.InvertingProxyOptions p = r.invertingProxy();
        if (p != null) {
            Map<String, Object> inverting = new LinkedHashMap<>();
            inverting.put("port", p.port());
            inverting.put("address", server.tunnel instanceof TunnelListener t && t.invertingProxy() != null
                    ? AdminServer.hostPort(t.invertingProxy().address()) : null);
            inverting.put("path", p.path());
            inverting.put("backends", p.backends().stream().sorted().toList());
            inverting.put("poll_timeout", duration(p.pollTimeout()));
            inverting.put("max_polls", p.maxPolls());
            inverting.put("max_polls_per_agent", p.maxPollsPerAgent());
            inverting.put("max_waiting_requests", p.maxWaitingRequests());
            m.put("inverting_proxy", inverting);
        }
        return m;
    }

    /**
     * An agent's reverse-tunnel settings ({@code withAgent}), or null for a proxy that is no agent:
     * its token {@value #REDACTED} (never asked of its supplier), the user information of its
     * relays' and outbound proxy's URIs redacted.
     */
    private static Map<String, Object> agent(org.microproxy.AgentOptions a) {
        if (a == null) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("relays", a.relays().stream().map(u -> redactUrls(u.toString())).toList());
        m.put("backend", a.backend());
        m.put("instance", a.instance());
        m.put("target", a.target() == null ? null : a.target().toString());
        m.put("connections", a.connections());
        m.put("token", a.token() == null ? null : REDACTED);
        m.put("trust", a.trust() == null ? "default" : "set");
        m.put("client_certificate", a.clientKeyMaterial() == null ? null
                : a.clientKeyMaterial().chain().get(0).getSubjectX500Principal().getName());
        m.put("client_private_key", a.clientKeyMaterial() == null ? null : REDACTED);
        m.put("backoff", a.backoff().toString());
        m.put("via", a.via() == null ? null : redactUrls(a.via().toString()));
        m.put("no_proxy", a.noProxy().isEmpty() ? null : "set");
        m.put("health_check", healthCheck(a.healthCheck()));
        m.put("http2", a.http2());
        m.put("forward_user", a.forwardUser());
        m.put("strip_authorization", a.stripAuthorization());
        m.put("tcp_ports", List.copyOf(a.tcpPorts()));
        m.put("tcp_host", a.tcpHost());
        m.put("allow_plaintext_for_tests", a.allowPlaintextForTests());
        return m;
    }

    /** An agent's health checks of its target, or null for none. */
    private static Map<String, Object> healthCheck(org.microproxy.AgentOptions.HealthCheck h) {
        if (h == null) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("path", h.path());
        m.put("interval", duration(h.interval()));
        m.put("timeout", duration(h.timeout()));
        m.put("unhealthy_threshold", h.unhealthyThreshold());
        m.put("healthy_threshold", h.healthyThreshold());
        return m;
    }

    private static String duration(Duration d) {
        return d == null ? null : d.toString();
    }

    private static String className(Object o) {
        return o == null ? null : o.getClass().getName();
    }

    /** The filters sources, by class name, chains flattened, in order. */
    private static List<String> filters(HttpFiltersSource source) {
        List<String> names = new ArrayList<>();
        addFilters(source, names);
        return names;
    }

    /**
     * The settings of the filters sources that give some ({@link org.microproxy.ConfigDumpSource}),
     * in the order of {@link #filters}: each one's class name as {@code filter}, then its settings.
     */
    private static List<Map<String, Object>> filterConfigs(HttpFiltersSource source) {
        List<Map<String, Object>> configs = new ArrayList<>();
        addFilterConfigs(source, configs);
        return configs;
    }

    private static void addFilterConfigs(HttpFiltersSource source, List<Map<String, Object>> configs) {
        if (source instanceof HttpFiltersChain chain) {
            for (HttpFiltersSource s : chain.sources()) addFilterConfigs(s, configs);
        } else if (source instanceof org.microproxy.ConfigDumpSource dumped) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("filter", source.getClass().getName());
            m.putAll(dumped.configDump());
            configs.add(m);
        }
    }

    private static void addFilters(HttpFiltersSource source, List<String> names) {
        if (source == null) return;
        if (source instanceof HttpFiltersChain chain) {
            for (HttpFiltersSource s : chain.sources()) addFilters(s, names);
        } else if (source.getClass() != org.microproxy.HttpFiltersSourceAdapter.class) {
            names.add(source.getClass().getName());
        }
    }

    /**
     * A command line as an object, Envoy's way: each {@code --option} with its value, its values
     * (a list) or {@code true} for a flag, repeated options as lists; values of options named for
     * secrets (passwords, tokens, credentials) redacted, as are the values of {@code --script-var}
     * ({@code NAME=[redacted]}) and the user information of URLs; of a proxy with a login nothing is shown. A secret or a proxy's option always takes the
     * argument after it as its value, even one that starts with {@code --}.
     */
    static Map<String, Object> commandLine(List<String> args) {
        Map<String, List<Object>> occurrences = new LinkedHashMap<>();
        List<String> loose = new ArrayList<>();
        int i = 0;
        while (i < args.size()) {
            String option = args.get(i++);
            if (!option.startsWith("-")) {
                loose.add(redactUrls(option));
                continue;
            }
            List<String> values = new ArrayList<>();
            // A secret option's value is redacted whatever it looks like: a token may begin with "--", and so may a proxy's login.
            if ((SECRET_OPTION.matcher(option).matches() || PROXY_OPTION.matcher(option).matches()) && i < args.size()) values.add(redactValue(option, args.get(i++)));
            while (i < args.size() && !args.get(i).startsWith("--")) values.add(redactValue(option, args.get(i++)));
            Object value = values.isEmpty() ? Boolean.TRUE : values.size() == 1 ? values.getFirst() : values;
            occurrences.computeIfAbsent(option, k -> new ArrayList<>()).add(value);
        }
        Map<String, Object> options = new LinkedHashMap<>();
        occurrences.forEach((option, values) -> options.put(option, values.size() == 1 ? values.getFirst() : values));
        if (!loose.isEmpty()) options.put("arguments", loose);
        return options;
    }

    private static String redactValue(String option, String value) {
        if (SECRET_OPTION.matcher(option).matches()) return REDACTED;
        if (option.equals("--script-var")) {
            int eq = value.indexOf('=');
            return eq < 0 ? REDACTED : value.substring(0, eq + 1) + REDACTED;
        }
        // (No part of one with a login: it may be written in any way, and one that a later one takes the place of was not judged.)
        if (PROXY_OPTION.matcher(option).matches()) return value.contains("@") ? REDACTED : ProxyUtils.listWithoutSecrets(value);
        return redactUrls(value);
    }
}

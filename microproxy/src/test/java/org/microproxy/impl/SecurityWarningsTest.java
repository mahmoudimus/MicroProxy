package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.DestinationPolicy;
import org.microproxy.Http3Options;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.ProtocolPolicy;
import org.microproxy.RelayOptions;
import org.microproxy.TunnelTokens;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.FaultInjection;
import org.microproxy.extras.StickyCookie;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SslContexts;

/** A proxy says at its start, once each, which settings in use weaken a protection, and what restores it. */
class SecurityWarningsTest {

    @TempDir
    Path dir;

    private final List<HttpProxyServer> servers = new ArrayList<>();
    private final List<LogRecord> logged = new CopyOnWriteArrayList<>();
    private final Logger logger = Logger.getLogger("org.microproxy.impl.SecurityWarnings");
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            logged.add(record);
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };

    @BeforeEach
    void listen() {
        logger.addHandler(handler);
    }

    @AfterEach
    void stop() {
        logger.removeHandler(handler);
        servers.forEach(HttpProxyServer::abort);
    }

    private HttpProxyServer start(HttpProxyServerBootstrap b) {
        HttpProxyServer server = b.start();
        servers.add(server);
        return server;
    }

    /** The settings warned of, in order, as the lines name them. */
    private List<String> warned() {
        List<String> settings = new ArrayList<>();
        for (LogRecord r : logged) {
            assertEquals(Level.WARNING, r.getLevel());
            String line = new java.util.logging.SimpleFormatter().formatMessage(r);
            assertTrue(line.contains("security warning setting="), line);
            assertFalse(line.contains("\n"), line);
            settings.add(line.replaceAll("(?s).*setting=(\\S+) .*", "$1"));
        }
        return settings;
    }

    private static HttpProxyServerBootstrap plain() {
        return MicroProxy.bootstrap().withPort(0);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> dumped(HttpProxyServer server) {
        Map<String, Object> dump = AdminConfigDump.dump((DefaultHttpProxyServer) server, null);
        Map<String, Object> first = ((List<Map<String, Object>>) dump.get("configs")).get(0);
        return (List<Map<String, Object>>) ((Map<String, Object>) first.get("bootstrap")).get("security_warnings");
    }

    @Test
    void theDefaultsWarnOfNothing() {
        HttpProxyServer server = start(plain());
        assertEquals(List.of(), warned());
        assertEquals(List.of(), dumped(server));
    }

    private void warnsOf(String setting, Consumer<HttpProxyServerBootstrap> weaken) {
        HttpProxyServerBootstrap b = plain();
        weaken.accept(b);
        HttpProxyServer server = start(b);
        assertEquals(List.of(setting), warned());
        assertEquals(List.of(setting), dumped(server).stream().map(m -> m.get("setting")).toList());
        logged.clear();
    }

    @Test
    void eachWeakeningSettingIsOneLine() throws Exception {
        warnsOf("allow_all_destinations", b -> b.withDestinationPolicy(DestinationPolicy.permitAll()));
        warnsOf("allow_internal", b -> b.withDestinationPolicy(DestinationPolicy.builder().allow("0.0.0.0/0").build()));
        warnsOf("allow_internal", b -> b.withDestinationPolicy(DestinationPolicy.builder().allow("::/0").build()));
        // (What a setting opens counts, not how it is written.)
        for (String[] blocks : new String[][] {{"0.0.0.0/1", "128.0.0.0/1"}, {"169.254.0.0/16"}, {"169.254.169.254"}, {"fd00::/8"}}) {
            warnsOf("allow_internal", b -> b.withDestinationPolicy(DestinationPolicy.builder().allow(blocks).build()));
        }
        warnsOf("connect_any_port", b -> b.withDestinationPolicy(DestinationPolicy.builder().connectPorts("1-65535").build()));
        warnsOf("connect_udp_any_port", b -> b.withConnectUdp(true)
                .withDestinationPolicy(DestinationPolicy.builder().connectUdpPorts("1024-65535").build()));
        for (String[] hops : new String[][] {{"0.0.0.0/0"}, {"0.0.0.0/1", "128.0.0.0/1"}, {"::/0"}, {"2000::/3"},
                {"0.0.0.0/1"}, {"128.0.0.0/1"}, {"64.0.0.0/2", "192.0.0.0/2"}, {"2000::/4"}, {"3000::/4"}, {"::ffff:0:0/96"}}) {
            warnsOf("trusted_proxies", b -> b.withTrustedProxies(hops));
        }
        warnsOf("local_rate_limit_shadow", b -> b.withFiltersSource(org.microproxy.extras.LocalRateLimiter.builder()
                .maxTokens(1).fillInterval(Duration.ofSeconds(1)).shadow(true).build()));
        warnsOf("decompress_requests_max_ratio",
                b -> b.withRequestDecompression(org.microproxy.RequestDecompression.builder().maxRatio(0).build()));
        warnsOf("strip_alt_svc_h3", b -> b.withTransparent(true).withAltSvcH3Stripping(false));
        warnsOf("connect_any_port", b -> b.withDestinationPolicy(DestinationPolicy.builder().connectAnyPort(true).build()));
        warnsOf("connect_udp_any_port", b -> b.withConnectUdp(true)
                .withDestinationPolicy(DestinationPolicy.builder().connectUdpAnyPort(true).build()));
        warnsOf("connect_ip_literals",
                b -> b.withDestinationPolicy(DestinationPolicy.builder().connectIpLiterals(true).build()));
        warnsOf("allow_chunked_length", b -> b.withAllowChunkedLength(true));
        warnsOf("allow_chunked_length", b -> b.onHttp1(p -> p.allowChunkedLength(true)));
        warnsOf("allow_trace", b -> b.withAllowTrace(true));
        warnsOf("http3_0rtt", b -> b.withHttp3Options(Http3Options.builder().zeroRtt(true).build())
                .withHttp3(true).withSslContextSource(new org.microproxy.tls.SelfSignedSslContextSource()));
        warnsOf("quic_without_proxy_protocol", b -> b.withHttp3Options(Http3Options.builder().quicWithoutProxyProtocol(true).build())
                .withHttp3(true).withSslContextSource(new org.microproxy.tls.SelfSignedSslContextSource())
                .withAcceptProxyProtocol(true).withProxyProtocolTrustedSources("10.0.0.0/8"));
        warnsOf("cache_single_user", b -> b.withHttpCache(org.microproxy.cache.HttpCache.builder().shared(false).build()));
        warnsOf("cache_single_user", b -> b.withFiltersSource(org.microproxy.HttpFiltersChain.of(
                org.microproxy.cache.HttpCache.builder().shared(false).build())));
        warnsOf("hook_failure_mode_allow", b -> b.withHookFailureModeAllow(true));
        warnsOf("global_downstream_max_connections", b -> b.withGlobalDownstreamMaxConnections(0));
        warnsOf("max_connections_per_client", b -> b.withMaxConnectionsPerClient(0));
        warnsOf("max_held_body_bytes", b -> b.withMaxHeldBodyBytes(0));
        for (String[] crowd : new String[][] {{"0.0.0.0/0"}, {"0.0.0.0/1", "128.0.0.0/1"}, {"2000::/3"}}) {
            warnsOf("shared_client_addresses", b -> b.withSharedClientAddresses(crowd));
        }
        warnsOf("ignore_hosts", b -> mitm(b).withIgnoreHosts("bank\\.test"));
        warnsOf("tcp_hosts", b -> b.withTcpHosts("bank\\.test"));
        warnsOf("quic_hosts", b -> mitm(b).withTransparent(true).withTransparentQuicPort(0).withQuicHosts("bank\\.test"));
        warnsOf("modify_headers", b -> b.withFiltersSource(org.microproxy.extras.ModifyHeaders.of("|~d ^bank|X-Tenant|a")));
        warnsOf("tls_protocols", b -> b.withTlsProtocols("TLSv1.2", "TLSv1.1"));
        warnsOf("tls_handshake_timeout", b -> tls(b).withTlsHandshakeTimeout(Duration.ZERO));
        warnsOf("idle_connection_timeout", b -> b.withIdleConnectionTimeout(0));
        warnsOf("request_head_timeout", b -> b.withRequestHeadTimeout(Duration.ZERO));
        warnsOf("max_headers_count", b -> b.onAllProtocols(p -> p.maxHeadersCount(0)));
        warnsOf("fault_header_control", b -> b.withFiltersSource(FaultInjection.builder().headerControl(true).build()));
        warnsOf("ext_authz_failure_mode_allow", b -> b.withFiltersSource(ExternalAuthorization.builder()
                .set("service", "http://127.0.0.1:9").failureModeAllow(true).build()));
        warnsOf("log_query_values", b -> ((DefaultHttpProxyServerBootstrap) b).logQueryValues(true));
        warnsOf("log_query_values", b -> b.withFiltersSource(org.microproxy.extras.HttpLogger.builder().showQueryValues(true).build()));
        warnsOf("log_query_values",
                b -> b.plusActivityTracker(org.microproxy.extras.ActivityLogger.builder().showQueryValues(true).build()));
        warnsOf("forwarded_headers", b -> b.withReverseProxy("http://origin.test").withForwardedHeaders(org.microproxy.ForwardedHeadersAction.KEEP));
        warnsOf("normalize_path", b -> b.withReverseProxy("http://origin.test").withNormalizePath(false));
        warnsOf("merge_slashes", b -> b.withReverseProxy("http://origin.test").withMergeSlashes(false));
        warnsOf("path_with_escaped_slashes_action", b -> b.withReverseProxy("http://origin.test")
                .withPathWithEscapedSlashesAction(org.microproxy.PathWithEscapedSlashesAction.KEEP_UNCHANGED));
        warnsOf("headers_with_underscores_action", b -> b.withReverseProxy("http://origin.test")
                .withHeadersWithUnderscoresAction(org.microproxy.HeadersWithUnderscoresAction.ALLOW));
        warnsOf("stickycookie_shared", b -> b.withFiltersSource(StickyCookie.of("~all").sharedByAllClients()));
        CertificateAuthority ca = CertificateAuthority.loadOrCreate(dir.resolve("ca.p12"), "secret".toCharArray(), "Test CA");
        warnsOf("mitm_trust_all",
                b -> b.withManInTheMiddle(new CertificateAuthorityMitmManager(ca, SslContexts.trustAll())));
    }

    /** Client certificates that anybody can have are no login, whatever else asks for one. */
    @Test
    void clientCertificatesThatAnybodyCanHaveAreWarnedOf() throws Exception {
        CertificateAuthority ca = CertificateAuthority.loadOrCreate(dir.resolve("site.p12"), "secret".toCharArray(), "Test CA");
        java.security.cert.X509Certificate everybodys = SslContexts.trustManagerOf(SslContexts.systemDefault()).getAcceptedIssuers()[0];
        for (java.security.cert.X509Certificate clients : List.of(ca.getCertificate(), everybodys)) {
            Path file = Files.writeString(dir.resolve("clients.pem"), "-----BEGIN CERTIFICATE-----\n"
                    + java.util.Base64.getMimeEncoder().encodeToString(clients.getEncoded()) + "\n-----END CERTIFICATE-----\n");
            start(plain().withSslContextSource(org.microproxy.tls.CertificateFiles.builder()
                    .keyStore(dir.resolve("site.p12"), "secret".toCharArray()).clientCa(file).build()));
            assertEquals(clients == everybodys ? List.of("listener_client_ca") : List.of(), warned());
        }
        logged.clear();
        start(plain().withAuthenticateSslClients(true).withSslContextSource(new org.microproxy.tls.SelfSignedSslContextSource(true, true)));
        assertEquals(List.of("withAuthenticateSslClients"), warned());
    }

    /** Passwords and tokens that cross a network in clear text, whoever asks for them. */
    @Test
    void loginsInClearTextAreWarnedOf() throws Exception {
        InetSocketAddress any = new InetSocketAddress("0.0.0.0", 0);
        org.microproxy.extras.BasicCredentials users = org.microproxy.extras.BasicCredentials.load(
                Files.writeString(dir.resolve("users"), "alice:a\n"));
        HttpProxyServer server = start(plain().withAddress(any).withProxyAuthenticator(users));
        assertEquals(List.of("proxy_auth_file"), warned());
        String line = new java.util.logging.SimpleFormatter().formatMessage(logged.get(0));
        assertTrue(line.contains(":" + server.getListenAddress().getPort() + " "), line);
        logged.clear();
        start(plain().withAddress(any).withProxyAuthenticator(users)
                .withSslContextSource(new org.microproxy.tls.SelfSignedSslContextSource()));
        start(plain().withProxyAuthenticator(users));
        assertEquals(List.of(), warned());
        start(plain().withAdmin(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0)).withAdminToken("SECRET"));
        assertEquals(List.of(), warned());
        start(plain().withAdmin(any).withAdminToken("SECRET"));
        assertEquals(List.of("admin_token"), warned());
        assertFalse(logged.get(0).getMessage().contains("SECRET"));
        logged.clear();
        SSLContext tls = CertificateAuthority.generate("relay-test").serverContext("localhost");
        start(plain().withAddress(any).withRelay(RelayOptions.builder().tunnelPort(0).tls(() -> tls)
                .authenticator(TunnelTokens.parse("docs=t0ken-1", "test")).userAuthenticator(users).build()));
        assertEquals(List.of("tunnel_user_auth"), warned());
        assertTrue(logged.get(0).getMessage().contains("password"), logged.get(0).getMessage());
    }

    /** A limit that is so high that nobody reaches it is none, whether an option or a program sets it. */
    @Test
    void limitsThatAreNoneAreWarnedOf() {
        warnsOf("stream_idle_timeout", b -> tls(b).withStreamIdleTimeout(Duration.ZERO));
        warnsOf("stream_idle_timeout", b -> http3(b, h -> { }).onHttp3(p -> p.streamIdleTimeout(Duration.ZERO)));
        warnsOf("connect_timeout", b -> b.withConnectTimeout(0));
        warnsOf("max_held_body_bytes", b -> b.withMaxHeldBodyBytes(Runtime.getRuntime().maxMemory()));
        warnsOf("max_request_headers_kb", b -> b.withMaxRequestHeadersKb(8192));
        warnsOf("max_request_headers_kb", b -> b.withMaxHeaderSize(1 << 30));
        warnsOf("max_request_headers_kb", b -> b.withMaxInitialLineLength(Integer.MAX_VALUE));
        warnsOf("max_request_headers_kb",
                b -> tls(b).withHttp2Options(org.microproxy.Http2Options.builder().maxHeaderListSize(1 << 30).build()));
        warnsOf("http2_max_concurrent_streams",
                b -> tls(b).withHttp2Options(org.microproxy.Http2Options.builder().maxConcurrentStreams(1_000_000).build()));
        warnsOf("Http2Options", b -> tls(b).withHttp2Options(org.microproxy.Http2Options.builder().maxRapidResets(1_000_000).build()));
        warnsOf("Http2Options", b -> tls(b).withHttp2Options(org.microproxy.Http2Options.builder().connectionWindowSize(1 << 30).build()));
        // (A short window counts as few as a high limit.)
        warnsOf("Http2Options", b -> tls(b).withHttp2Options(org.microproxy.Http2Options.builder().rateWindow(Duration.ofMillis(1)).build()));
        warnsOf("http3_max_concurrent_streams", b -> http3(b, h -> h.maxConcurrentStreams(1_000_000)));
        warnsOf("Http3Options", b -> http3(b, h -> h.maxUnknownFrames(1_000_000)));
        warnsOf("masque_max_udp_flows", b -> http3(b, h -> h.connectUdpMaxFlows(10_000_000, 10_000_000)).withConnectUdp(true));
        warnsOf("withMaxWebSocketMessageSize", b -> b.withMaxWebSocketMessageSize(Integer.MAX_VALUE)
                .withFiltersSource(org.microproxy.extras.ModifyHeaders.of("|~all|X-Fine|a")));
        warnsOf("withMaxWebSocketFrameBufferSize", b -> b.withMaxWebSocketFrameBufferSize(Integer.MAX_VALUE)
                .withFiltersSource(org.microproxy.extras.ModifyHeaders.of("|~all|X-Fine|a")));
        warnsOf("decompress_requests_max_bytes", b -> b.withRequestDecompression(
                org.microproxy.RequestDecompression.builder().maxDecompressedBytes(1L << 40).build()));
        start(tls(plain()).withMaxRequestHeadersKb(512).withStreamIdleTimeout(Duration.ofMinutes(5))
                .withHttp2Options(org.microproxy.Http2Options.builder().maxConcurrentStreams(1000).maxPings(1000).build())
                .withMaxWebSocketMessageSize(64 << 20).withMaxHeldBodyBytes(Runtime.getRuntime().maxMemory() / 2));
        assertEquals(List.of(), warned(), "more than the defaults, and still limits");
    }

    private static HttpProxyServerBootstrap http3(HttpProxyServerBootstrap b, Consumer<Http3Options.Builder> options) {
        Http3Options.Builder h = Http3Options.builder();
        options.accept(h);
        return b.withHttp3Options(h.build()).withHttp3(true).withSslContextSource(new org.microproxy.tls.SelfSignedSslContextSource());
    }

    /** Breakers are off unless configured: that is no weakening, but saying unlimited is. */
    @Test
    void breakersThatAreSaidToBeUnlimitedAreWarnedOf() {
        org.microproxy.CircuitBreakers.Thresholds none = org.microproxy.CircuitBreakers.Thresholds.unlimited();
        warnsOf("circuit_breakers", b -> b.withCircuitBreakers(org.microproxy.CircuitBreakers.unlimited()));
        warnsOf("circuit_breakers", b -> b.withCircuitBreakers(org.microproxy.CircuitBreakers.defaults().forHost("a.test:80", none)));
        warnsOf("circuit_breakers", b -> b.withCircuitBreakers(org.microproxy.CircuitBreakers.of(
                org.microproxy.CircuitBreakers.Thresholds.parse("max_requests=unlimited"))));
        start(plain().withCircuitBreakers(org.microproxy.CircuitBreakers.defaults()));
        start(plain().withCircuitBreakers(org.microproxy.CircuitBreakers.unlimited()
                .forHost("a.test:80", org.microproxy.CircuitBreakers.Thresholds.defaults())));
        assertEquals(List.of(), warned());
    }

    @Test
    void whatClientsShareOrKeepIsWarnedOf() {
        warnsOf("half_closed_clients", b -> b.withHalfClosedClients(true));
        warnsOf("use_shared_server_connection_pool", b -> b.withSharedServerConnectionPool(true));
        warnsOf("HttpLogger.redactNothing", b -> b.withFiltersSource(org.microproxy.extras.HttpLogger.builder().redactNothing().build()));
        start(plain().withFiltersSource(org.microproxy.extras.HttpLogger.builder().build()));
        assertEquals(List.of(), warned());
    }

    @Test
    void anAgentThatTakesAnyRelayIsWarnedOf() {
        for (SSLContext trust : List.of(SslContexts.trustAll(), SslContexts.systemDefault())) {
            DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) plain().withAgent(org.microproxy.AgentOptions.builder()
                    .relay(java.net.URI.create("https://relay.test")).backend("docs").token(() -> "t0ken").trust(trust)
                    .target(org.microproxy.ReverseProxyMode.parse("http://127.0.0.1:1")).build());
            assertEquals(SslContexts.trustsAll(SslContexts.trustManagerOf(trust)) ? List.of("AgentOptions.trust") : List.of(),
                    BootstrapView.securityWarnings(b).stream().filter(s -> s.startsWith("Agent")).toList());
        }
    }

    /** Whatever the list trips over, the proxy starts, or does not start at all: it never half does. */
    @Test
    void theWarningsKeepNoProxyFromStarting() throws Exception {
        HttpProxyServer server = start(plain());
        DefaultHttpProxyServer broken = (DefaultHttpProxyServer) server;
        broken.config.tlsProtocols = null; // (No setter takes it: some state that nobody thought of.)
        SecurityWarnings.log(broken);
        assertEquals(List.of("security_warnings"), dumped(server).stream().map(m -> m.get("setting")).toList());
        assertEquals(1, logged.size());
        assertTrue(new java.util.logging.SimpleFormatter().formatMessage(logged.get(0)).contains("NullPointerException"));
    }

    /** Nor does a logger that fails, whatever the program logs with. */
    @Test
    void aLoggerThatFailsKeepsNoProxyFromStarting() throws Exception {
        Handler broken = new Handler() {
            @Override
            public void publish(LogRecord record) {
                throw new IllegalStateException("no log today");
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        logger.addHandler(broken);
        try {
            HttpProxyServer server = start(plain().withAllowTrace(true).withAllowChunkedLength(true));
            assertEquals(org.microproxy.ServerState.LIVE, server.state());
        } finally {
            logger.removeHandler(broken);
        }
        assertEquals(List.of("allow_chunked_length", "allow_trace"), warned(), "each is tried");
    }

    /** What a duration's conversion to nanoseconds cannot hold is as long as anybody waits. */
    @Test
    void durationsWithoutEndAreNoTrouble() throws Exception {
        Duration endless = Duration.ofSeconds(Long.MAX_VALUE);
        HttpProxyServerBootstrap b = plain().withSslContextSource(new org.microproxy.tls.SelfSignedSslContextSource()).withHttp3(true)
                .withReverseProxy("http://127.0.0.1:1").withSharedServerConnectionPool(true)
                .withHttp2Options(org.microproxy.Http2Options.builder().rateWindow(endless).settingsAckTimeout(endless).build())
                .withHttp3Options(Http3Options.builder().rateWindow(endless).upstreamHandshakeTimeout(endless)
                        .upstreamFailureTimeout(endless).altSvcMaxAge(endless).transparentRelayIdleTimeout(endless)
                        .transparentPendingTimeout(endless).connectUdpIdleTimeout(endless).connectUdpReleaseWait(endless).build())
                .withIdleConnectionTimeout(endless).withTlsHandshakeTimeout(endless).withRequestHeadTimeout(endless)
                .withMaxConnectionDuration(endless).withDrainTimeout(endless).withRequestTimeout(endless).withStreamIdleTimeout(endless)
                .withMaxStreamDuration(endless).withPoolIdleTimeout(endless).withUpstreamMaxConnectionDuration(endless)
                .withUpstreamDrainTimeout(endless);
        HttpProxyServer server = start(b);
        for (java.net.http.HttpClient.Version version : java.net.http.HttpClient.Version.values()) {
            try (java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder().version(version).sslContext(SslContexts.trustAll())
                    .build()) {
                assertEquals(502, client.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create("https://localhost:"
                        + server.getListenAddress().getPort() + "/")).build(), java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode(),
                        version.toString());
            }
        }
        assertFalse(warned().contains("security_warnings"), logged.toString());
        // (Not each is used by these requests.)
        for (Object settings : List.of(b.withDrainTime(endless), ((DefaultHttpProxyServerBootstrap) b).http2Options,
                ((DefaultHttpProxyServerBootstrap) b).http3Options)) {
            int durations = 0;
            for (java.lang.reflect.Field f : settings.getClass().getDeclaredFields()) {
                if (f.getType() != Duration.class) continue;
                f.setAccessible(true);
                assertTrue(((Duration) f.get(settings)).toNanos() > 0, f.getName());
                durations++;
            }
            assertTrue(durations >= 2, settings.getClass().getName());
        }
    }

    /** A manager of the program's own may choose by the server it is asked for, and is asked for none here. */
    @Test
    void onlyOurOwnCertificatesAreAskedAndOnce() throws Exception {
        java.util.concurrent.atomic.AtomicInteger source = new java.util.concurrent.atomic.AtomicInteger();
        List<String> asked = new CopyOnWriteArrayList<>();
        org.microproxy.SslContextSource own = new org.microproxy.tls.SelfSignedSslContextSource(true, true);
        HttpProxyServer server = start(plain().withAuthenticateSslClients(true).withSslContextSource(() -> {
            source.incrementAndGet();
            return own.getSslContext();
        }).withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("Test CA"), SslContexts.trustAll()) {
            @Override
            public SSLContext serverSslContext(String host, int port) {
                asked.add(host);
                return super.serverSslContext(host, port);
            }
        }));
        assertEquals(1, source.get());
        assertEquals(List.of(), asked);
        assertEquals(List.of("withAuthenticateSslClients"), warned());
        // (Nor does whoever reads the list later.)
        for (int i = 0; i < 3; i++) assertEquals(1, dumped(server).size());
        assertEquals(1, source.get());
    }

    private static HttpProxyServerBootstrap tls(HttpProxyServerBootstrap b) {
        return b.withSslContextSource(new org.microproxy.tls.SelfSignedSslContextSource());
    }

    private static HttpProxyServerBootstrap mitm(HttpProxyServerBootstrap b) {
        return b.withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("Test CA")));
    }

    /** Settings that are weak wherever they count, and none that depends on nothing. */
    private static HttpProxyServerBootstrap weakEverywhere() {
        return plain().onAllProtocols(p -> p.maxHeadersCount(0).streamIdleTimeout(Duration.ZERO).filterConnectAnswer(false)
                        .servePlainHttpAfterConnect(false).headersWithUnderscoresAction(org.microproxy.HeadersWithUnderscoresAction.ALLOW))
                .withRequestHeadTimeout(Duration.ZERO).withAllowChunkedLength(true).withHalfClosedClients(true)
                .withTlsHandshakeTimeout(Duration.ZERO).withForwardedHeaders(org.microproxy.ForwardedHeadersAction.KEEP).withNormalizePath(true).withMergeSlashes(true)
                .withHttp2Options(org.microproxy.Http2Options.builder().maxConcurrentStreams(1_000_000).maxHeaderListSize(1 << 30).build())
                .withHttp3Options(Http3Options.builder().maxConcurrentStreams(1_000_000).maxUnknownFrames(10_000_000)
                        .transparentMaxBufferedBytes(1L << 40).connectUdpMaxFlows(10_000_000, 10_000_000).zeroRtt(true).build())
                .withDestinationPolicy(DestinationPolicy.builder().connectAnyPort(true).connectUdpAnyPort(true).connectIpLiterals(true).build())
                .withIgnoreHosts("bank\\.test").withTcpHosts("bank\\.test").withQuicHosts("bank\\.test")
                .withMaxWebSocketMessageSize(Integer.MAX_VALUE).withMaxHeldBodyBytes(0);
    }

    /** Checks what is said of a {@code kind} of proxy; that it holds bodies without a limit is said of every one. */
    private void judges(String kind, Consumer<HttpProxyServerBootstrap> listener, String... expected) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) weakEverywhere();
        listener.accept(b);
        List<String> said = new ArrayList<>();
        for (SecurityWarnings.Warning w : SecurityWarnings.of(b, SecurityWarnings.Seen.of(b))) {
            String protocols = w.allows().startsWith("from HTTP/") ? w.allows().substring(5, w.allows().indexOf(" clients")) : "";
            String names = w.allows().contains("(no limit: ") ? w.allows().replaceAll(".*\\(no limit: (.*)\\)", "$1") : "";
            said.add(w.setting() + (protocols + names).replace("HTTP/", "=").replace(", ", ""));
        }
        assertEquals(java.util.Set.of(all(expected, "max_held_body_bytes")), new java.util.TreeSet<>(said), kind);
    }

    /** A setting is judged where it counts: a limit of a protocol that nobody can speak to the proxy is no weakness. */
    @Test
    void whatIsOffIsNotJudged() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Test CA");
        Consumer<HttpProxyServerBootstrap> mitm = b -> b.withManInTheMiddle(new CertificateAuthorityMitmManager(ca));
        SSLContext tunnelTls = ca.serverContext("localhost");
        String[] forward = {"connect_any_port", "connect_ip_literals", "tcp_hosts"};
        String[] http1 = {"request_head_timeout=1", "allow_chunked_length", "half_closed_clients"};
        judges("HTTP/1 only", b -> { }, all(forward, http1, "max_headers_count=1", "filter_connect_answer=1"));
        // (The handshake of SOCKS, and the ClientHello that a transparent client begins with, have TLS's time.)
        judges("SOCKS", b -> b.withSocksServer(true), all(forward, http1, "max_headers_count=1", "filter_connect_answer=1",
                "tls_handshake_timeout"));
        judges("transparent", b -> b.withTransparent(true), all(forward, http1, "max_headers_count=1", "filter_connect_answer=1",
                "tls_handshake_timeout"));
        judges("HTTP/2 only", b -> b.withHttp2CleartextOnly(true), all(forward, "max_headers_count=2", "filter_connect_answer=2",
                "stream_idle_timeout=2", "max_request_headers_kb", "http2_max_concurrent_streamsstreams"));
        // (Inside a CONNECT stream that is opened, a client may speak HTTP/1.)
        judges("HTTP/2 only, interception", mitm.andThen(b -> b.withHttp2CleartextOnly(true)), all(forward, http1, "max_headers_count=1=2",
                "filter_connect_answer=1=2", "stream_idle_timeout=2", "max_request_headers_kb", "http2_max_concurrent_streamsstreams",
                "serve_plain_http_after_connect=1=2", "tls_handshake_timeout", "ignore_hosts"));
        // (QUIC that is not opened is relayed: its limits count, and those of the HTTP/3 in it do not.)
        judges("transparent QUIC that is relayed", b -> b.withTransparent(true).withTransparentQuicPort(0), all(forward, http1,
                "max_headers_count=1", "filter_connect_answer=1", "tls_handshake_timeout", "Http3OptionstransparentMaxBufferedBytes"));
        judges("interception", mitm, all(forward, http1, "max_headers_count=1=2", "filter_connect_answer=1=2", "stream_idle_timeout=2",
                "serve_plain_http_after_connect=1=2", "tls_handshake_timeout", "max_request_headers_kb", "http2_max_concurrent_streamsstreams",
                "ignore_hosts"));
        judges("interception, HTTP/1 only", mitm.andThen(b -> b.withHttp2(false)), all(forward, http1, "max_headers_count=1",
                "filter_connect_answer=1", "serve_plain_http_after_connect=1", "tls_handshake_timeout", "ignore_hosts"));
        judges("TLS and HTTP/3", (b -> tls(b).withHttp3(true)), all(forward, http1, "max_headers_count=1=2=3",
                "filter_connect_answer=1=2=3", "stream_idle_timeout=2=3", "tls_handshake_timeout", "max_request_headers_kb",
                "http2_max_concurrent_streamsstreams", "http3_max_concurrent_streamsstreams", "Http3OptionsmaxUnknownFrames", "http3_0rtt"));
        judges("transparent QUIC", mitm.andThen(b -> b.withTransparent(true).withHttp2(false).withTransparentQuicPort(0)), all(forward, http1,
                "max_headers_count=1=3", "filter_connect_answer=1=3", "serve_plain_http_after_connect=1=3", "stream_idle_timeout=3",
                "tls_handshake_timeout", "http3_max_concurrent_streamsstreams", "Http3OptionsmaxUnknownFramestransparentMaxBufferedBytes",
                "http3_0rtt", "ignore_hosts", "quic_hosts"));
        judges("CONNECT-UDP", (b -> tls(b).withHttp2(false).withConnectUdp(true)), all(forward, http1, "max_headers_count=1",
                "filter_connect_answer=1", "tls_handshake_timeout", "masque_max_udp_flowsflowsflows of a connection", "connect_udp_any_port"));
        judges("reverse", b -> b.withReverseProxy("http://origin.test"), all(http1, "max_headers_count=1",
                "headers_with_underscores_action=1", "forwarded_headers"));
        judges("relay", b -> b.withRelay(RelayOptions.builder().tunnelPort(0).tls(() -> tunnelTls)
                .authenticator(TunnelTokens.parse("docs=t0ken-1", "test")).backendAccess(Map.of("docs", RelayOptions.Access.PUBLIC)).build()),
                all(http1, "max_headers_count=1", "headers_with_underscores_action=1", "forwarded_headers", "tls_handshake_timeout"));
        judges("agent", b -> b.withAgent(org.microproxy.AgentOptions.builder().relay(java.net.URI.create("https://relay.test")).backend("docs")
                .token(() -> "t0ken").target(org.microproxy.ReverseProxyMode.parse("http://127.0.0.1:1")).build()),
                all(http1, "max_headers_count=1=2", "stream_idle_timeout=2", "http2_max_concurrent_streamsstreams",
                        "max_request_headers_kb"));
    }

    private static String[] all(String[] more, String... settings) {
        return java.util.stream.Stream.concat(java.util.Arrays.stream(more), java.util.Arrays.stream(settings)).toArray(String[]::new);
    }

    private static String[] all(String[] more, String[] others, String... settings) {
        return all(all(more, others), settings);
    }

    /** Neither hides the other, though each makes the other worse. */
    @Test
    void twoWeakSettingsAreTwoLines() {
        start(plain().withGlobalDownstreamMaxConnections(0).withMaxConnectionsPerClient(0));
        assertEquals(List.of("global_downstream_max_connections", "max_connections_per_client"), warned());
    }

    /** Each rule that somebody else's server can be found by is a line of its own, but none twice, nor again for a clone. */
    @Test
    void eachLooseRuleIsALineThatNamesItsPattern() {
        HttpProxyServer first = start(mitm(plain()).withIgnoreHosts("bank\\.test", "shop\\.test", "bank\\.test", "^fine\\.test:443$"));
        assertEquals(List.of("ignore_hosts", "ignore_hosts"), warned());
        assertEquals(2, dumped(first).size(), "nor in the dump: " + dumped(first));
        String line = new java.util.logging.SimpleFormatter().formatMessage(logged.get(1));
        assertTrue(line.contains("so that shop\\.test finds them are not intercepted"), line);
        assertTrue(line.contains("To restore the protection: write the host whole"), line);
        logged.clear();
        start(first.clone().withPort(0).withIgnoreHosts("bank\\.test", "new\\.test"));
        assertEquals(List.of("ignore_hosts"), warned());
        assertTrue(new java.util.logging.SimpleFormatter().formatMessage(logged.get(0)).contains("new\\.test"));
    }

    /** The settings that are warned of here all have something secret in them, or next to them. */
    @Test
    void noLineAndNoDumpHasASecret() {
        HttpProxyServer server = start(plain().withAdmin(new InetSocketAddress("0.0.0.0", 0)).withAdminToken("SECRET").withAllowTrace(true)
                .withFiltersSource(org.microproxy.HttpFiltersChain.of(
                        org.microproxy.extras.ModifyHeaders.of("|~d ^bank|Authorization|SECRET"),
                        org.microproxy.extras.ModifyBody.of("|~d ^bank|a|SECRET"),
                        org.microproxy.extras.MapRemote.of("|~d bank$|a|https://SECRET.test/"),
                        ExternalAuthorization.builder().set("service", "http://user:SECRET@127.0.0.1:9").failureModeAllow(true).build(),
                        StickyCookie.of("~all").sharedByAllClients())));
        assertEquals(List.of("admin_token", "allow_trace", "stickycookie_shared", "ext_authz_failure_mode_allow", "modify_headers", "modify_body",
                "map_remote"), warned());
        for (LogRecord r : logged) assertFalse(r.getMessage().contains("SECRET"), r.getMessage());
        assertFalse(dumped(server).toString().contains("SECRET"), dumped(server).toString());
    }

    /** What compares settings, before they are used say, asks for the list alone. */
    @Test
    void theListComesFromTheSettingsAloneAndChangesNothing() {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) plain().withAllowTrace(true).withAdminInsecure(true)
                .withAdmin(new InetSocketAddress("0.0.0.0", 0)).withTcpHosts("bank\\.test");
        List<SecurityWarnings.Warning> first = SecurityWarnings.of(b, SecurityWarnings.Seen.of(b));
        assertEquals(first, SecurityWarnings.of(b, SecurityWarnings.Seen.of(b)));
        assertEquals(List.of(), warned());
        HttpProxyServer server = start(b);
        assertEquals(List.of("allow_trace", "admin_insecure", "tcp_hosts"), warned(), "none was taken for told");
        assertEquals(first.stream().map(SecurityWarnings.Warning::key).toList(),
                SecurityWarnings.of((DefaultHttpProxyServer) server).stream().map(SecurityWarnings.Warning::key).toList());
    }

    @Test
    void aStatsListenerIsWarnedOfUnlessItIsOnLoopback() {
        start(plain().withStatsListener(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0)));
        assertEquals(List.of(), warned());
        HttpProxyServer open = start(plain().withStatsListener(new InetSocketAddress("0.0.0.0", 0)));
        assertEquals(List.of("stats_address"), warned());
        String line = new java.util.logging.SimpleFormatter().formatMessage(logged.get(0));
        assertTrue(line.contains(":" + open.getStatsListenerAddress().getPort() + " "), line);
    }

    /** The relay of {@code tokens}' backends, with TLS, so that only what {@code options} do is warned of. */
    private HttpProxyServer relay(Consumer<RelayOptions.Builder> options) {
        SSLContext tls = CertificateAuthority.generate("relay-test").serverContext("localhost");
        RelayOptions.Builder b = RelayOptions.builder().tunnelPort(0).tls(() -> tls)
                .authenticator(TunnelTokens.parse("docs=t0ken-1\nmail=t0ken-2", "test")).backends(List.of("docs", "mail"));
        options.accept(b);
        return start(plain().withRelay(b.build()));
    }

    @Test
    void aRelayThatServesItsBackendsToAnyoneNamesThem() {
        relay(b -> { });
        assertEquals(List.of("tunnel_user_auth"), warned());
        String line = new java.util.logging.SimpleFormatter().formatMessage(logged.get(0));
        assertTrue(line.contains("docs, mail"), line);
        assertFalse(line.contains("t0ken"), line);
        logged.clear();
        relay(b -> b.backendAccess(Map.of("docs", RelayOptions.Access.PUBLIC)));
        assertEquals(List.of("tunnel_user_auth"), warned());
        line = new java.util.logging.SimpleFormatter().formatMessage(logged.get(0));
        assertTrue(line.contains("backends mail without"), line);
    }

    @Test
    void aRelayWithALoginOrWhoseBackendsAreSaidToBePublicDoesNotWarn() throws Exception {
        relay(b -> b.backendAccess(Map.of("docs", RelayOptions.Access.PUBLIC, "mail", RelayOptions.Access.PUBLIC)));
        Path users = Files.writeString(dir.resolve("users"), "alice:a\n");
        org.microproxy.extras.BasicCredentials credentials = org.microproxy.extras.BasicCredentials.load(users);
        relay(b -> b.userAuthenticator(credentials));
        assertEquals(List.of(), warned());
    }

    @Test
    void theInsecureTunnelOptionIsWarnedOf() {
        start(plain().withRelay(RelayOptions.builder().tunnelPort(0).authenticator(TunnelTokens.parse("docs=t0ken", "test"))
                .allowPlaintextForTests(true).backendAccess(Map.of("docs", RelayOptions.Access.PUBLIC)).build()));
        assertEquals(List.of("tunnel_allow_plaintext"), warned());
    }

    /** A reverse proxy's clients choose no server; a script does, by what they send. */
    @Test
    void whatAllDestinationsMeansDependsOnWhoPicksThem() {
        start(plain().withDestinationPolicy(DestinationPolicy.permitAll()));
        start(plain().withDestinationPolicy(DestinationPolicy.permitAll()).withReverseProxy("http://origin.test"));
        assertEquals(List.of("allow_all_destinations", "allow_all_destinations"), warned());
        assertTrue(new java.util.logging.SimpleFormatter().formatMessage(logged.get(0)).contains("clients can reach"));
        assertTrue(new java.util.logging.SimpleFormatter().formatMessage(logged.get(1)).contains("a filter or script"));
    }

    /** A program that opens its proxy to others is not refused, as the launcher would, but told. */
    @Test
    void anOpenProxyIsWarnedOfAndOneWithALoginOrFixedServersIsNot() throws Exception {
        InetSocketAddress any = new InetSocketAddress("0.0.0.0", 0);
        HttpProxyServer open = start(plain().withAddress(any));
        assertEquals(List.of("allow_open_proxy"), warned());
        String line = new java.util.logging.SimpleFormatter().formatMessage(logged.get(0));
        assertTrue(line.contains(":" + open.getListenAddress().getPort() + " "), line);
        logged.clear();
        start(plain().withAddress(any).withReverseProxy("http://origin.test"));
        start(plain().withAddress(any).withSslContextSource(new org.microproxy.tls.SelfSignedSslContextSource())
                .withProxyAuthenticator(org.microproxy.extras.BasicCredentials.load(
                        Files.writeString(dir.resolve("users"), "alice:a\n"))));
        assertEquals(List.of(), warned());
    }

    @Test
    void whatNamesAFewIsNotWarnedOf() {
        start(plain().withSharedClientAddresses("203.0.113.0/24").withTrustedProxies("10.0.0.0/8", "203.0.113.0/24", "fd00::/8", "64.0.0.0/2", "64.0.0.0/2", "2600::/8")
                .withAltSvcH3Stripping(false)
                .withDestinationPolicy(DestinationPolicy.builder().allow("10.0.0.0/8", "192.168.0.0/16").allowHost("api.internal")
                        .connectPorts("8000-8100").build()));
        assertEquals(List.of(), warned());
    }

    @Test
    void anAdminWithoutATokenOffLoopbackIsWarnedOfAndOneOnLoopbackIsNot() {
        InetSocketAddress loopback = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);
        start(plain().withAdmin(loopback).withAdminInsecure(true));
        assertEquals(List.of(), warned());
        start(plain().withAdmin(new InetSocketAddress("0.0.0.0", 0)).withAdminInsecure(true).withAdminToken("t0ken"));
        assertEquals(List.of("admin_token"), warned(), "the token crosses the network");
        logged.clear();
        start(plain().withAdmin(new InetSocketAddress("0.0.0.0", 0)).withAdminInsecure(true));
        assertEquals(List.of("admin_insecure"), warned());
    }

    /** What the option for a predecessor's behaviour restores, each on its own, and not what the operator set safe. */
    @Test
    void compatibilityNamesEachProtectionItTakesAway() throws Exception {
        start(mitm(plain()).withLittleProxyCompatibility(true));
        assertEquals(List.of("max_headers_count", "serve_plain_http_after_connect", "filter_connect_answer"), warned());
        logged.clear();
        start(mitm(plain()).onHttp1(p -> p.preset(ProtocolPolicy.littleProxy())));
        assertEquals(List.of("max_headers_count", "serve_plain_http_after_connect", "filter_connect_answer"), warned());
        logged.clear();
        start(mitm(plain()).withLittleProxyCompatibility(true)
                .onHttp1(p -> p.maxHeadersCount(100).servePlainHttpAfterConnect(true)));
        assertEquals(List.of("filter_connect_answer"), warned());
        logged.clear();
        start(mitm(plain()).withLittleProxyCompatibility(true).onAllProtocols(p -> p.preset(ProtocolPolicy.defaults())));
        assertEquals(List.of(), warned());
    }

    /** One line for a setting, whichever and however many protocols it is set for; the line says which. */
    @Test
    void aSettingOfSeveralProtocolsIsOneLineThatNamesThem() {
        start(http3(plain(), h -> { }).onHttp2(p -> p.maxHeadersCount(0)).onHttp3(p -> p.maxHeadersCount(0)));
        assertEquals(List.of("max_headers_count"), warned());
        String line = new java.util.logging.SimpleFormatter().formatMessage(logged.get(0));
        assertTrue(line.contains("HTTP/2") && line.contains("HTTP/3") && !line.contains("HTTP/1"), line);
        assertTrue(line.contains("max_headers_count=100"), line);
    }

    @Test
    void aCloneDoesNotSayItAgainButSaysWhatIsNew() {
        HttpProxyServer first = start(plain().withAllowTrace(true));
        assertEquals(List.of("allow_trace"), warned());
        logged.clear();
        start(first.clone().withPort(0));
        assertEquals(List.of(), warned());
        HttpProxyServer third = start(first.clone().withPort(0).withAllowChunkedLength(true));
        assertEquals(List.of("allow_chunked_length"), warned());
        assertEquals(List.of("allow_chunked_length", "allow_trace"),
                dumped(third).stream().map(m -> m.get("setting")).sorted().toList(), "the dump has both");
    }

    @ParameterizedTest
    @ValueSource(strings = {"allow_trace", "allow_chunked_length", "allow_all_destinations", "connect_any_port"})
    void aPropertiesFileWarnsAsWell(String key) throws Exception {
        Path file = Files.writeString(dir.resolve("p.properties"), "port=0\n" + key + "=true\n");
        start(MicroProxy.bootstrapFromFile(file));
        assertEquals(List.of(key), warned());
    }

    @Test
    void aProxyThatDoesNotStartSaysNothing() throws Exception {
        try (java.net.ServerSocket taken = new java.net.ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            assertThrows(RuntimeException.class, () -> MicroProxy.bootstrap().withAllowTrace(true)
                    .withAddress(new InetSocketAddress(InetAddress.getLoopbackAddress(), taken.getLocalPort())).start());
        }
        assertEquals(List.of(), warned());
    }

    /** What a provider of tokens takes that it need not, and what a route lets a client choose. */
    @Test
    void eachWeakeningOfTokensIsOneLine(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.nio.file.Path keys = java.nio.file.Files.writeString(dir.resolve("keys.json"),
                new org.microproxy.JwtTestSupport.Signer("k", "ES256").jwks());
        List<org.microproxy.UpstreamCluster> clusters = List.of(org.microproxy.UpstreamCluster.parse("api=http://127.0.0.1:9"));
        java.util.function.BiFunction<String, String, Consumer<HttpProxyServerBootstrap>> with = (provider, first) -> b -> {
            List<org.microproxy.ReverseRoutes.Route> routes = new ArrayList<>();
            if (first != null) routes.add(org.microproxy.ReverseRoutes.Route.parse(first, clusters));
            routes.add(org.microproxy.ReverseRoutes.Route.parse("any -> api jwt:corp", clusters));
            b.withJwtProviders(org.microproxy.JwtProvider.parse("corp=issuer:https://id.test local_jwks:\"" + keys + "\" " + provider))
                    .withReverseRoutes(org.microproxy.ReverseRoutes.of(routes));
        };
        start(apply(plain(), with.apply("audiences:api clock_skew_seconds:300", null)));
        start(apply(plain(), with.apply("audiences:api", "path:/open -> api jwt:none")));
        // (Preflights are let past the providers that there are.)
        start(plain().withJwtBypassCorsPreflight(true));
        assertEquals(List.of(), warned());
        warnsOf("jwt_provider.corp", with.apply("audiences:*", null));
        warnsOf("jwt_provider.corp", with.apply("audiences:api require_expiration:false", null));
        warnsOf("jwt_provider.corp", with.apply("audiences:api clock_skew_seconds:301", null));
        warnsOf("jwt_bypass_cors_preflight", b -> with.apply("audiences:api", null).accept(b.withJwtBypassCorsPreflight(true)));
        warnsOf("jwt_client_chooses", with.apply("audiences:api", "header:X-Internal=1 -> api jwt:none jwt_client_chooses:true"));
        warnsOf("jwt_client_chooses", with.apply("audiences:api", "path:/help -> api prefix_rewrite:/x jwt:none jwt_client_chooses:true"));
        // Said without need, it opens nothing.
        start(apply(plain(), with.apply("audiences:api", "path:/open -> api jwt:none jwt_client_chooses:true")));
        assertEquals(List.of(), warned());
        // Each weakness of a provider has a line of its own.
        start(apply(plain(), with.apply("audiences:* require_expiration:false", null)));
        assertEquals(List.of("jwt_provider.corp", "jwt_provider.corp"), warned());
        logged.clear();
        // Keys that a server withdrew, for more than a week.
        HttpProxyServer server = start(apply(plain(), b -> b.withJwtProviders(org.microproxy.JwtProvider.parse(
                "corp=issuer:https://id.test audiences:api remote_jwks:https://127.0.0.1:1/ max_stale_ms:604800000"))
                .withReverseRoutes(org.microproxy.ReverseRoutes.of(List.of(org.microproxy.ReverseRoutes.Route.parse("any -> api jwt:corp", clusters))))));
        assertEquals(List.of("jwt_provider.corp"), dumped(server).stream().map(m -> m.get("setting")).toList());
    }

    private static HttpProxyServerBootstrap apply(HttpProxyServerBootstrap b, Consumer<HttpProxyServerBootstrap> settings) {
        settings.accept(b);
        return b;
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.echo;
import static org.microproxy.TestSupport.echoedHeader;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.cache.DiskCacheStore;
import org.microproxy.cache.MemoryCacheStore;
import org.microproxy.dns.DnssecHostResolver;
import org.microproxy.extras.ActivityLogger;
import org.microproxy.extras.ConcurrencyLimiter;
import org.microproxy.contentviews.ContentViews;
import org.microproxy.extras.HttpLogger;
import org.microproxy.extras.LogFormat;
import org.microproxy.extras.ResponseCompressor;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.BootstrapView;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.StatsdSink;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.warc.WarcRecorder;

/**
 * The command line: every {@link Launcher} flag is parsed into the bootstrap it should configure
 * (without starting a server), and a few launches check the flags end to end.
 */
class LauncherTest {

    private final ByteArrayOutputStream console = new ByteArrayOutputStream();
    private final List<HttpProxyServer> servers = new ArrayList<>();
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        servers.forEach(HttpProxyServer::abort);
        for (AutoCloseable c : closeables) {
            c.close();
        }
    }

    private PrintStream out() {
        return new PrintStream(console, true, StandardCharsets.UTF_8);
    }

    private Launcher.Parsed parse(String... args) throws IOException {
        Launcher.Parsed parsed = Launcher.parse(args, out());
        if (parsed != null) closeables.addAll(parsed.resources());
        return parsed;
    }

    private BootstrapView view(String... args) throws IOException {
        return BootstrapView.of(parse(args).bootstrap());
    }

    private HttpProxyServer launch(String... args) throws IOException {
        HttpProxyServer server = Launcher.start(args, out());
        servers.add(server);
        return server;
    }

    private HttpServer origin(com.sun.net.httpserver.HttpHandler handler) {
        HttpServer origin = TestSupport.origin(handler);
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private static List<ChainedProxy> route(ChainedProxyManager manager, HttpMethod method, String uri) {
        Queue<ChainedProxy> queue = new ArrayDeque<>();
        manager.lookupChainedProxies(new DefaultHttpRequest(HttpVersion.HTTP_1_1, method, uri), queue, null);
        return List.copyOf(queue);
    }

    // --- help, defaults, unknown options ------------------------------------------------------

    @Test
    void socketWaitsRegisterDirectlyOnJdk21UnlessSetOtherwise() {
        String key = "jdk.useDirectRegister";
        String before = System.getProperty(key);
        try {
            System.clearProperty(key);
            Launcher.registerSocketWaitsDirectly();
            assertEquals(Runtime.version().feature() == 21 ? "true" : null, System.getProperty(key),
                    "JDK 21 is asked to register directly; later JDKs always do and have no such property");
            System.setProperty(key, "false");
            Launcher.registerSocketWaitsDirectly();
            assertEquals("false", System.getProperty(key), "a value set on the command line is kept");
        } finally {
            if (before == null) System.clearProperty(key);
            else System.setProperty(key, before);
        }
    }

    @Test
    void helpListsEveryOptionAndStartsNothing() throws IOException {
        assertNull(Launcher.start(new String[] {"--help"}, out()));
        String usage = console.toString(StandardCharsets.UTF_8);
        for (String flag : List.of("--config", "--port", "--address", "--server", "--name", "--transparent",
                "--idle-timeout", "--connect-timeout", "--request-head-timeout", "--max-requests-per-connection",
                "--max-connection-duration", "--drain-timeout", "--request-timeout", "--stream-idle-timeout",
                "--max-stream-duration", "--max-headers-count", "--max-request-headers-kb", "--headers-with-underscores",
                "--upstream-max-requests-per-connection", "--upstream-max-connection-duration", "--upstream-drain-timeout",
                "--global-downstream-max-connections", "--max-connections-per-client",
                "--tls-handshake-timeout", "--tls-protocols", "--littleproxy-compat", "--proxy-alias",
                "--throttle", "--chained-proxy-backoff", "--chained-proxy-backoff-deterministic",
                "--accept-proxy-protocol",
                "--send-proxy-protocol", "--upstream-proxy", "--upstream-https-proxy", "--no-proxy", "--env-proxy",
                "--strip-tracing-headers", "--strip-request-headers",
                "--dnssec", "--dnssec-resolver", "--activity-log-format", "--access-log", "--access-log-format",
                "--access-log-json", "--access-log-filter", "--metrics", "--statsd", "--dogstatsd", "--stats-prefix",
                "--stats-max-clusters", "--stats-cluster-lru", "--stats-per-host", "--log-http", "--log-http-json",
                "--log-http-view", "--proto-descriptors", "--shared-pool", "--max-concurrent-per-client", "--cache-dir", "--cache-size", "--cache-memory", "--offline", "--warc-dir", "--mitm", "--mitm-ca",
                "--mitm-ca-password", "--mitm-trust-all", "--http2", "--http2-upstream", "--http2-cleartext",
                "--http2-max-streams", "--http3", "--http3-upstream", "--http3-upstream-hosts", "--http3-max-streams",
                "--no-http3-alt-svc", "--http3-retry", "--http3-0rtt", "--no-http3-upstream-0rtt", "--quic-congestion",
                "--qlog-dir", "--qlog-max-files", "--masque", "--masque-udp-template", "--masque-udp-idle-timeout",
                "--masque-max-udp-flows", "--masque-max-udp-flows-per-connection", "--masque-release-wait",
                "--masque-intercept-quic", "--masque-quic-ports", "--quic-hosts", "--quic-framing", "--quic-max-message-size",
                "--quic-message-error-code", "--listener-keystore", "--listener-keystore-password", "--ignore-hosts", "--allow-hosts", "--tcp-hosts", "--transparent-tls-port",
                "--transparent-quic-port", "--transparent-quic-relay-idle-timeout", "--mode", "--socks",
                "--reverse",
                "--keep-host-header", "--allow-requests-to-origin-server", "--no-originate-tls", "--originate-tls",
                "--admin-port", "--admin-address",
                "--admin-token", "--admin-token-file", "--drain-time", "--drain-strategy", "--health-check-path",
                "--health-check-pass-through", "--tunnel-port", "--tunnel-path", "--tunnel-tokens",
                "--tunnel-default-backend", "--tunnel-routes", "--tunnel-backend", "--tunnel-to", "--tunnel-connections",
                "--tunnel-token", "--tunnel-token-file", "--tunnel-token-env", "--tunnel-allow-plaintext",
                "--tunnel-same-listener", "--tunnel-tcp-ports", "--help")) {
            assertTrue(usage.contains(flag + " "), "usage lacks " + flag);
        }
        console.reset();
        assertNull(Launcher.parse(new String[] {"--port", "0", "-h"}, out()), "-h also only prints help");
        assertTrue(console.toString(StandardCharsets.UTF_8).startsWith("Usage:"));
    }

    @Test
    void tlsModeFlags() throws IOException {
        HttpProxyServerBootstrap b = parse("--ignore-hosts", "example\\.com", "--ignore-hosts", "^10\\.",
                "--allow-hosts", "\\.test:443$", "--transparent-tls-port", "8443", "--keep-host-header",
                "--reverse", "http://origin.test:8080").bootstrap();
        assertEquals(List.of(List.of("example\\.com", "^10\\."), List.of("\\.test:443$")), BootstrapView.hostRules(b));
        assertEquals(8443, BootstrapView.transparentTlsPort(b));
        assertTrue(BootstrapView.keepHostHeader(b));
        assertEquals(new ReverseProxyMode("http", "origin.test", 8080), BootstrapView.reverseProxy(b));

        HttpProxyServerBootstrap mode = parse("--mode", "reverse:tcp://10.0.0.1:22").bootstrap();
        assertEquals(new ReverseProxyMode("tcp", "10.0.0.1", 22), BootstrapView.reverseProxy(mode));
        assertTrue(view("--mode", "transparent").transparent());
        assertNull(BootstrapView.reverseProxy(parse("--mode", "regular").bootstrap()));
        assertTrue(view("--allow-requests-to-origin-server").allowRequestToOriginServer());
        // TLS origination for clients' https:// requests is on unless turned off; the last flag wins.
        assertTrue(BootstrapView.tlsOrigination(parse().bootstrap()));
        assertFalse(BootstrapView.tlsOrigination(parse("--no-originate-tls").bootstrap()));
        assertTrue(BootstrapView.tlsOrigination(parse("--no-originate-tls", "--originate-tls").bootstrap()));
        assertTrue(BootstrapView.socksServer(parse("--mode", "socks5").bootstrap()));
        assertFalse(BootstrapView.socksServer(parse("--mode", "socks5", "--mode", "regular").bootstrap()));
        assertNull(BootstrapView.reverseProxy(parse("--reverse", "https://a.test", "--mode", "socks5").bootstrap()));
        assertFalse(BootstrapView.socksServer(parse("--mode", "socks5", "--reverse", "https://a.test").bootstrap()));
        assertTrue(BootstrapView.socksDetection(parse("--socks").bootstrap()));
        assertFalse(BootstrapView.socksDetection(parse().bootstrap()));
        assertThrows(IllegalArgumentException.class, () -> parse("--mode", "socks4"));
        assertThrows(IllegalArgumentException.class, () -> parse("--reverse", "tcp://no-port.test"));
        assertThrows(IllegalArgumentException.class, () -> parse("--ignore-hosts", "(unclosed"));
        assertEquals(List.of("^mail\\.", "imap"),
                BootstrapView.tcpHosts(parse("--tcp-hosts", "^mail\\.", "--tcp-hosts", "imap").bootstrap()));
        assertThrows(IllegalArgumentException.class, () -> parse("--tcp-hosts", "[unclosed"));
        assertEquals(List.of("^doq\\.", "custom"),
                BootstrapView.quicHosts(parse("--quic-hosts", "^doq\\.", "--quic-hosts", "custom").bootstrap()));
        assertThrows(IllegalArgumentException.class, () -> parse("--quic-hosts", "[unclosed"));
        org.microproxy.quic.QuicFraming framing = parse("--quic-framing", "myproto=varint,*=none",
                "--quic-max-message-size", "4096", "--quic-message-error-code", "0x10").bootstrap().getQuicFraming();
        assertEquals(java.util.Map.of("doq", "u16", "myproto", "varint", "*", "none"), framing.rules());
        assertEquals(4096, framing.maxMessageSize());
        assertEquals(16, framing.errorCode());
        assertEquals(java.util.Map.of("doq", "u16"), parse().bootstrap().getQuicFraming().rules());
        assertThrows(IllegalArgumentException.class, () -> parse("--quic-framing", "doq"));
        assertThrows(IllegalArgumentException.class, () -> parse("--quic-max-message-size", "0"));
        assertThrows(IllegalArgumentException.class, () -> parse("--transparent-tls-port", "0"));
    }

    @Test
    void transparentQuicFlags() throws IOException {
        HttpProxyServerBootstrap b = parse("--transparent", "--transparent-quic-port", "4433",
                "--transparent-quic-relay-idle-timeout", "45", "--http3-retry").bootstrap();
        assertEquals(4433, BootstrapView.transparentQuicPort(b));
        assertEquals(java.time.Duration.ofSeconds(45), BootstrapView.http3Options(b).transparentRelayIdleTimeout());
        assertTrue(BootstrapView.http3Options(b).retry());
        HttpProxyServerBootstrap defaults = parse().bootstrap();
        assertEquals(-1, BootstrapView.transparentQuicPort(defaults));
        assertEquals(java.time.Duration.ofSeconds(60), BootstrapView.http3Options(defaults).transparentRelayIdleTimeout());
        assertFalse(BootstrapView.http3Options(defaults).retry());
        assertThrows(IllegalArgumentException.class, () -> parse("--transparent-quic-port", "70000"));
        assertEquals(Http3Options.QuicCongestionControl.CUBIC, BootstrapView.http3Options(defaults).quicCongestionControl());
        assertEquals(Http3Options.QuicCongestionControl.BBR,
                BootstrapView.http3Options(parse("--quic-congestion", "bbr").bootstrap()).quicCongestionControl());
        assertEquals(Http3Options.QuicCongestionControl.NEW_RENO,
                BootstrapView.http3Options(parse("--quic-congestion", "newreno").bootstrap()).quicCongestionControl());
        assertThrows(IllegalArgumentException.class, () -> parse("--quic-congestion", "vegas"));
        assertNull(BootstrapView.http3Options(defaults).qlogDirectory(), "no qlog by default");
        Http3Options qlog = BootstrapView.http3Options(parse("--qlog-dir", "/tmp/q", "--qlog-max-files", "7").bootstrap());
        assertEquals(java.nio.file.Path.of("/tmp/q"), qlog.qlogDirectory());
        assertEquals(7, qlog.qlogMaxFiles());
        java.util.Properties qlogProps = new java.util.Properties();
        qlogProps.setProperty("qlog_dir", "/tmp/q2");
        qlogProps.setProperty("qlog_max_files", "9");
        Http3Options qlogFromFile = BootstrapView.http3Options(BootstrapView.fromProperties(qlogProps));
        assertEquals(java.nio.file.Path.of("/tmp/q2"), qlogFromFile.qlogDirectory());
        assertEquals(9, qlogFromFile.qlogMaxFiles());

        java.util.Properties p = new java.util.Properties();
        p.setProperty("transparent", "true");
        p.setProperty("transparent_quic_port", "0");
        p.setProperty("transparent_quic_relay_idle_timeout", "30");
        p.setProperty("http3_retry", "true");
        p.setProperty("http3_0rtt", "true");
        p.setProperty("http3_upstream_0rtt", "false");
        HttpProxyServerBootstrap fromFile = BootstrapView.fromProperties(p);
        assertEquals(0, BootstrapView.transparentQuicPort(fromFile));
        assertEquals(java.time.Duration.ofSeconds(30), BootstrapView.http3Options(fromFile).transparentRelayIdleTimeout());
        assertTrue(BootstrapView.http3Options(fromFile).retry());
        assertTrue(BootstrapView.http3Options(fromFile).zeroRtt());
        assertFalse(BootstrapView.http3Options(fromFile).upstreamZeroRtt());
    }

    @Test
    void masqueFlagsAndProperties() throws IOException {
        HttpProxyServerBootstrap b = parse("--masque-udp-template", "/udp?h={target_host}&p={target_port}",
                "--masque-udp-idle-timeout", "20", "--masque-max-udp-flows", "100",
                "--masque-max-udp-flows-per-connection", "4", "--masque-release-wait", "0").bootstrap();
        Http3Options h3 = BootstrapView.http3Options(b);
        assertEquals("/udp?h={target_host}&p={target_port}", h3.connectUdpTemplate());
        assertEquals(java.time.Duration.ofSeconds(20), h3.connectUdpIdleTimeout());
        assertEquals(100, h3.connectUdpMaxFlows());
        assertEquals(4, h3.connectUdpMaxFlowsPerConnection());
        assertEquals(java.time.Duration.ZERO, h3.connectUdpReleaseWait());
        assertThrows(IllegalArgumentException.class, () -> parse("--masque-release-wait", "-1"));
        Http3Options defaults = BootstrapView.http3Options(parse("--masque-max-udp-flows", "10").bootstrap());
        assertEquals("/.well-known/masque/udp/{target_host}/{target_port}/", defaults.connectUdpTemplate());
        assertEquals(10, defaults.connectUdpMaxFlows());
        assertEquals(64, defaults.connectUdpMaxFlowsPerConnection());
        assertEquals(java.time.Duration.ofMillis(250), defaults.connectUdpReleaseWait());
        assertThrows(IllegalArgumentException.class, () -> parse("--masque-udp-template", "/udp/{target_host}/"));
        assertFalse(BootstrapView.connectUdp(b), "CONNECT-UDP on the TCP listener is off by default");
        assertTrue(BootstrapView.connectUdp(parse("--masque").bootstrap()));

        java.util.Properties p = new java.util.Properties();
        p.setProperty("masque", "true");
        assertTrue(BootstrapView.connectUdp(BootstrapView.fromProperties(p)));
        p.remove("masque");
        p.setProperty("masque_udp_template", "/m/{target_host}/{target_port}");
        p.setProperty("masque_udp_idle_timeout", "5");
        p.setProperty("masque_max_udp_flows_per_connection", "8");
        p.setProperty("masque_release_wait", "1000");
        Http3Options fromFile = BootstrapView.http3Options(BootstrapView.fromProperties(p));
        assertEquals("/m/{target_host}/{target_port}", fromFile.connectUdpTemplate());
        assertEquals(java.time.Duration.ofSeconds(5), fromFile.connectUdpIdleTimeout());
        assertEquals(4096, fromFile.connectUdpMaxFlows());
        assertEquals(8, fromFile.connectUdpMaxFlowsPerConnection());
        assertEquals(java.time.Duration.ofSeconds(1), fromFile.connectUdpReleaseWait());
        assertFalse(fromFile.connectUdpInterceptQuic());
        assertEquals(java.util.Set.of(443), fromFile.connectUdpQuicPorts());
    }

    @Test
    void masqueQuicFlagsAndProperties() throws IOException {
        Http3Options h3 = BootstrapView.http3Options(parse("--masque-intercept-quic", "--masque-quic-ports", "443, 8443").bootstrap());
        assertTrue(h3.connectUdpInterceptQuic());
        assertEquals(java.util.Set.of(443, 8443), h3.connectUdpQuicPorts());
        Http3Options any = BootstrapView.http3Options(parse("--masque-intercept-quic", "--masque-quic-ports", "any").bootstrap());
        assertEquals(java.util.Set.of(), any.connectUdpQuicPorts(), "every port");
        Http3Options defaults = BootstrapView.http3Options(parse("--masque-intercept-quic").bootstrap());
        assertEquals(java.util.Set.of(443), defaults.connectUdpQuicPorts());
        assertThrows(IllegalArgumentException.class, () -> parse("--masque-quic-ports", "https"));
        assertThrows(IllegalArgumentException.class, () -> parse("--masque-quic-ports", "70000"));

        java.util.Properties p = new java.util.Properties();
        p.setProperty("masque_intercept_quic", "true");
        p.setProperty("masque_quic_ports", "4433");
        p.setProperty("quic_hosts", "^doq\\., custom");
        HttpProxyServerBootstrap fromFile = BootstrapView.fromProperties(p);
        assertTrue(BootstrapView.http3Options(fromFile).connectUdpInterceptQuic());
        assertEquals(java.util.Set.of(4433), BootstrapView.http3Options(fromFile).connectUdpQuicPorts());
        assertEquals(List.of("^doq\\.", "custom"), BootstrapView.quicHosts(fromFile));
        p.setProperty("quic_framing", "chat=lf");
        p.setProperty("quic_max_message_size", "512");
        p.setProperty("quic_message_error_code", "7");
        org.microproxy.quic.QuicFraming framing = BootstrapView.fromProperties(p).getQuicFraming();
        assertEquals(java.util.Map.of("doq", "u16", "chat", "lf"), framing.rules());
        assertEquals(512, framing.maxMessageSize());
        assertEquals(7, framing.errorCode());
    }

    @Test
    void tlsModeProperties() {
        java.util.Properties p = new java.util.Properties();
        p.setProperty("ignore_hosts", "example\\.com:443$, ^a{1,3}\\.test");
        p.setProperty("allow_hosts", "\\.internal");
        p.setProperty("mode", "reverse:https://origin.test");
        p.setProperty("keep_host_header", "true");
        p.setProperty("transparent_tls_port", "9443");
        p.setProperty("tcp_hosts", "^mail\\., \\.mqtt\\.test");
        HttpProxyServerBootstrap b = BootstrapView.fromProperties(p);
        assertEquals(List.of(List.of("example\\.com:443$", "^a{1,3}\\.test"), List.of("\\.internal")),
                BootstrapView.hostRules(b));
        assertEquals(new ReverseProxyMode("https", "origin.test", 443), BootstrapView.reverseProxy(b));
        assertTrue(BootstrapView.keepHostHeader(b));
        assertEquals(9443, BootstrapView.transparentTlsPort(b));
        assertEquals(List.of("^mail\\.", "\\.mqtt\\.test"), BootstrapView.tcpHosts(b));
        java.util.Properties t = new java.util.Properties();
        t.setProperty("mode", "transparent");
        assertTrue(BootstrapView.of(BootstrapView.fromProperties(t)).transparent());
        java.util.Properties s = new java.util.Properties();
        s.setProperty("mode", "socks5");
        assertTrue(BootstrapView.socksServer(BootstrapView.fromProperties(s)));
        java.util.Properties d = new java.util.Properties();
        d.setProperty("socks", "true");
        assertTrue(BootstrapView.socksDetection(BootstrapView.fromProperties(d)));
    }

    @Test
    void metricsFlags() throws IOException {
        assertSame(StatsRegistry.NOOP, parse().bootstrap().getStats());
        StatsRegistry on = parse("--metrics").bootstrap().getStats();
        assertTrue(on.enabled());
        assertEquals("envoy", on.prefix());
        assertEquals(StatsRegistry.Overflow.OTHER, on.clusterOverflow());
        assertFalse(on.perHostClusters());
        StatsRegistry tuned = parse("--stats-prefix", "microproxy", "--stats-max-clusters", "5", "--stats-cluster-lru",
                "--stats-per-host").bootstrap().getStats();
        assertTrue(tuned.enabled(), "the stats flags imply --metrics");
        assertEquals("microproxy", tuned.prefix());
        assertEquals(5, tuned.maxClusters());
        assertEquals(StatsRegistry.Overflow.LRU, tuned.clusterOverflow());
        assertTrue(tuned.perHostClusters());
        Launcher.Parsed statsd = parse("--statsd", "127.0.0.1:8125");
        assertTrue(statsd.bootstrap().getStats().enabled(), "--statsd implies --metrics");
        assertTrue(statsd.resources().stream().anyMatch(r -> r instanceof StatsdSink));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse("--statsd", "nowhere"));
        assertTrue(e.getMessage().contains("host:port"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> parse("--stats-prefix", "a.b"));
        assertThrows(IllegalArgumentException.class, () -> parse("--stats-max-clusters", "0"));
    }

    @Test
    void metricsProperties() {
        java.util.Properties p = new java.util.Properties();
        p.setProperty("metrics", "true");
        assertTrue(BootstrapView.fromProperties(p).getStats().enabled());
        java.util.Properties prefixed = new java.util.Properties();
        prefixed.setProperty("stats_prefix", "edge_");
        assertEquals("edge", BootstrapView.fromProperties(prefixed).getStats().prefix());
        assertSame(StatsRegistry.NOOP, BootstrapView.fromProperties(new java.util.Properties()).getStats());
    }

    @Test
    void theLaunchedProxyPushesItsStatsToStatsd() throws Exception {
        HttpServer origin = origin(TestSupport.fixed(200, "ok"));
        try (java.net.DatagramSocket statsd = new java.net.DatagramSocket(
                new InetSocketAddress(TestSupport.LOOPBACK, 0))) {
            statsd.setSoTimeout(10_000);
            HttpProxyServer server = launch("--port", "0", "--name", "edge", "--statsd",
                    "127.0.0.1:" + statsd.getLocalPort());
            assertEquals(200, get(client(server), url(origin, "/")).statusCode());
            // Stopping flushes once more, whatever the interval.
            server.stop();
            StringBuilder received = new StringBuilder();
            while (!received.toString().contains("envoy.http.edge.downstream_rq_2xx:1|c")) {
                java.net.DatagramPacket packet = new java.net.DatagramPacket(new byte[65536], 65536);
                statsd.receive(packet);
                received.append(new String(packet.getData(), 0, packet.getLength(), StandardCharsets.UTF_8)).append('\n');
            }
            assertTrue(received.toString().contains("envoy.cluster.direct.upstream_rq_total:1|c"), received.toString());
        }
    }

    @Test
    void http2Flags() throws IOException {
        // HTTP/2 to clients and servers is on by default (the codec is on the test class path) and
        // left unset, so that it can fall back to HTTP/1.1 without the codec; h2c is off.
        HttpProxyServerBootstrap defaults = parse().bootstrap();
        assertTrue(BootstrapView.http2(defaults));
        assertTrue(BootstrapView.http2Upstream(defaults));
        assertNull(BootstrapView.http2Setting(defaults));
        assertNull(BootstrapView.http2UpstreamSetting(defaults));
        assertFalse(BootstrapView.http2Cleartext(defaults));
        HttpProxyServerBootstrap on = parse("--http2", "--http2-max-streams", "250").bootstrap();
        assertTrue(BootstrapView.http2(on));
        assertEquals(Boolean.TRUE, BootstrapView.http2Setting(on), "--http2 asks for HTTP/2 explicitly");
        assertEquals(250, on.getHttp2Options().maxConcurrentStreams());
        assertEquals(Http2Options.DEFAULT.initialWindowSize(), on.getHttp2Options().initialWindowSize());
        assertNull(BootstrapView.http2UpstreamSetting(on));
        assertFalse(BootstrapView.http2Cleartext(on));
        HttpProxyServerBootstrap both = parse("--http2-upstream", "--http2-cleartext").bootstrap();
        assertEquals(Boolean.TRUE, BootstrapView.http2UpstreamSetting(both));
        assertTrue(BootstrapView.http2Cleartext(both));
        assertNull(BootstrapView.http2Setting(both));
        assertFalse(BootstrapView.http2CleartextOnly(both));
        assertTrue(BootstrapView.http2CleartextOnly(parse("--http2-cleartext-only").bootstrap()));
        HttpProxyServerBootstrap off = parse("--no-http2", "--no-http2-upstream").bootstrap();
        assertFalse(BootstrapView.http2(off));
        assertFalse(BootstrapView.http2Upstream(off));
        assertFalse(BootstrapView.http2Cleartext(off));
        HttpProxyServerBootstrap clientsOnly = parse("--no-http2-upstream").bootstrap();
        assertTrue(BootstrapView.http2(clientsOnly));
        assertFalse(BootstrapView.http2Upstream(clientsOnly));
        HttpProxyServerBootstrap serversOnly = parse("--no-http2").bootstrap();
        assertFalse(BootstrapView.http2(serversOnly));
        assertTrue(BootstrapView.http2Upstream(serversOnly));
        // The last of --http2 and --no-http2 wins, as with the other --no- flags.
        assertTrue(BootstrapView.http2(parse("--no-http2", "--http2").bootstrap()));
        assertFalse(BootstrapView.http2Upstream(parse("--http2-upstream", "--no-http2-upstream").bootstrap()));
        // Connection coalescing is off unless asked for, and keeps the other options.
        assertFalse(off.getHttp2Options().coalesceConnections());
        assertFalse(on.getHttp2Options().coalesceConnections());
        HttpProxyServerBootstrap coalesce = parse("--http2-upstream", "--http2-coalesce", "--http2-max-streams", "50")
                .bootstrap();
        assertTrue(coalesce.getHttp2Options().coalesceConnections());
        assertEquals(50, coalesce.getHttp2Options().maxConcurrentStreams());
    }

    @Test
    void http3Flags() throws IOException {
        HttpProxyServerBootstrap off = parse().bootstrap();
        assertFalse(BootstrapView.http3(off));
        assertFalse(BootstrapView.http3Upstream(off));
        assertTrue(off.getHttp3Options().altSvc());
        assertFalse(off.getHttp3Options().zeroRtt(), "0-RTT to the proxy is off by default");
        assertTrue(off.getHttp3Options().upstreamZeroRtt(), "0-RTT to servers is on by default");
        HttpProxyServerBootstrap on = parse("--mode", "reverse:https://example.com", "--http3", "--http3-max-streams", "250",
                "--no-http3-alt-svc", "--http3-upstream", "--http3-upstream-hosts", "\\.example\\.com:",
                "--http3-upstream-hosts", "^api\\.", "--http3-0rtt", "--no-http3-upstream-0rtt").bootstrap();
        assertTrue(on.getHttp3Options().zeroRtt());
        assertFalse(on.getHttp3Options().upstreamZeroRtt());
        assertTrue(BootstrapView.http3(on));
        assertTrue(BootstrapView.http3Upstream(on));
        assertEquals(250, on.getHttp3Options().maxConcurrentStreams());
        assertFalse(on.getHttp3Options().altSvc());
        assertEquals(List.of("\\.example\\.com:", "^api\\."), BootstrapView.http3UpstreamHosts(on));
    }

    @Test
    void listenerKeyStoreFlagsServeTlsWithItsCertificate(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Listener CA");
        java.nio.file.Path store = dir.resolve("listener.p12");
        ca.save(store, "pw".toCharArray());
        HttpProxyServerBootstrap b = parse("--listener-keystore", store.toString(), "--listener-keystore-password", "pw")
                .bootstrap();
        SslContextSource source = BootstrapView.sslContextSource(b);
        assertTrue(source instanceof org.microproxy.tls.KeyStoreSslContextSource, String.valueOf(source));
        assertEquals(ca.getCertificate(), source.getKeyMaterial("anything").chain().getFirst());
        assertThrows(java.io.IOException.class,
                () -> parse("--listener-keystore", dir.resolve("missing.p12").toString()));
    }

    @Test
    void noArgumentsGiveTheDefaults() throws IOException {
        BootstrapView v = view();
        assertEquals("MicroProxy", v.name());
        assertEquals(8080, v.address().getPort());
        assertTrue(v.address().getAddress().isLoopbackAddress(), "local only by default");
        assertTrue(v.allowLocalOnly());
        assertFalse(v.transparent());
        assertEquals(Duration.ofSeconds(70), v.idleConnectionTimeout());
        assertEquals(40_000, v.connectTimeoutMs());
        assertNull(v.proxyAlias());
        assertEquals(0, v.readThrottle());
        assertEquals(0, v.writeThrottle());
        assertFalse(v.acceptProxyProtocol());
        assertFalse(v.sendProxyProtocol());
        assertNull(v.chainProxyManager());
        assertNull(v.mitmManager());
        assertNull(v.httpCache());
        assertInstanceOf(DefaultHostResolver.class, v.serverResolver());
        assertTrue(v.activityTrackers().isEmpty());
        assertFalse(v.sharedServerConnectionPool());
    }

    @Test
    void unknownOptionsAndStrayArgumentsAreRejectedWithTheUsage() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse("--bogus"));
        assertTrue(e.getMessage().startsWith("unknown option: --bogus"), e.getMessage());
        assertTrue(e.getMessage().contains("Usage:"), "the error shows the usage");
        assertThrows(IllegalArgumentException.class, () -> parse("extra", "arguments"));
        // Underscored LittleProxy spellings are not accepted.
        assertThrows(IllegalArgumentException.class, () -> parse("--proxy_alias", "x"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"--config", "--port", "--address", "--name", "--idle-timeout", "--connect-timeout",
        "--proxy-alias", "--throttle", "--chained-proxy-backoff", "--chained-proxy-backoff-deterministic", "--upstream-proxy", "--upstream-https-proxy", "--no-proxy",
        "--dnssec-resolver", "--activity-log-format", "--access-log", "--access-log-format", "--access-log-json",
        "--access-log-filter", "--statsd", "--dogstatsd", "--stats-prefix", "--stats-max-clusters",
        "--log-http", "--log-http-view", "--proto-descriptors",
        "--cache-dir", "--cache-size", "--cache-memory",
        "--warc-dir", "--qlog-dir", "--mitm-ca", "--mitm-ca-password"})
    void optionsWithoutTheirValueAreRejected(String flag) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse("--port", "0", flag));
        assertEquals(flag + " needs a value", e.getMessage());
    }

    @Test
    void throttleNeedsBothRates() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse("--throttle", "1000"));
        assertEquals("--throttle needs a value", e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"--port", "--idle-timeout", "--connect-timeout", "--cache-size", "--cache-memory"})
    void nonNumericValuesNameTheOption(String flag) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse(flag, "lots"));
        assertEquals(flag + " needs a number, got: lots", e.getMessage());
    }

    @Test
    void badThrottleAndLogFormatValuesAreExplained() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse("--throttle", "1k", "2k"));
        assertEquals("--throttle needs a number, got: 1k", e.getMessage());
        e = assertThrows(IllegalArgumentException.class, () -> parse("--activity-log-format", "fancy"));
        assertTrue(e.getMessage().startsWith("unknown --activity-log-format: fancy; expected one of [CLF, "),
                e.getMessage());
    }

    @Test
    void missingOrDirectoryConfigFilesAreUsageErrors(@TempDir Path dir) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> parse("--config", dir.resolve("absent.properties").toString()));
        assertTrue(e.getMessage().startsWith("--config file not found: "), e.getMessage());
        assertTrue(e.getMessage().endsWith("absent.properties"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> parse("--config", dir.toString()));
    }

    @Test
    void outOfRangePortsFailToStart() {
        assertThrows(IllegalArgumentException.class, () -> launch("--port", "-1"));
        assertThrows(IllegalArgumentException.class, () -> launch("--port", "999999"));
    }

    // --- listening -----------------------------------------------------------------------------

    @Test
    void portAddressServerAndName() throws IOException {
        assertEquals(0, view("--port", "0").address().getPort());
        assertEquals(new InetSocketAddress("127.0.0.1", 9999), view("--address", "127.0.0.1:9999").address());
        assertEquals(new InetSocketAddress("127.0.0.1", 8080), view("--address", "127.0.0.1").address(),
                "the port defaults to 8080");
        InetSocketAddress v6 = view("--address", "[::1]:0").address();
        assertTrue(v6.getAddress().isLoopbackAddress() && v6.getAddress().getAddress().length == 16, v6.toString());
        // The last of --port / --address wins.
        assertEquals(7000, view("--address", "127.0.0.1:9999", "--port", "7000").address().getPort());

        BootstrapView server = view("--server", "--port", "0");
        assertFalse(server.allowLocalOnly());
        assertTrue(server.address().getAddress().isAnyLocalAddress(), server.address().toString());

        assertEquals("edge-7", view("--name", "edge-7").name());
    }

    @Test
    void launchedServerListensWhereToldAndIsNamed() throws IOException {
        HttpProxyServer proxy = launch("--address", "127.0.0.1:0", "--name", "launched-by-test");
        assertEquals("127.0.0.1", proxy.getListenAddress().getAddress().getHostAddress());
        assertTrue(proxy.getListenAddress().getPort() > 0);
        assertTrue(Thread.getAllStackTraces().keySet().stream()
                .anyMatch(t -> t.getName().equals("launched-by-test-acceptor")), "threads carry the --name");
        assertTrue(console.toString(StandardCharsets.UTF_8).contains("MicroProxy listening on " + proxy.getListenAddress()));
        HttpServer origin = origin(echo());
        assertEquals(200, get(client(proxy), url(origin, "/")).statusCode());
    }

    @Test
    void serverFlagListensOnAllInterfaces() throws IOException {
        HttpProxyServer proxy = launch("--server", "--port", "0");
        assertTrue(proxy.getListenAddress().getAddress().isAnyLocalAddress(), proxy.getListenAddress().toString());
    }

    // --- message handling and timeouts ---------------------------------------------------------

    @Test
    void transparentAliasAndTimeoutsAreParsed() throws IOException {
        BootstrapView v = view("--transparent", "--proxy-alias", "gw", "--idle-timeout", "5",
                "--connect-timeout", "1234");
        assertTrue(v.transparent());
        assertEquals("gw", v.proxyAlias());
        assertEquals(Duration.ofSeconds(5), v.idleConnectionTimeout());
        assertEquals(1234, v.connectTimeoutMs());
        assertEquals(Duration.ZERO, view("--idle-timeout", "0").idleConnectionTimeout(), "0 disables the timeout");
    }

    @Test
    void connectionStreamAndHeaderLimitFlagsReachTheBootstrap() throws IOException {
        HttpProxyServerBootstrap b = parse("--max-requests-per-connection", "10", "--max-connection-duration", "120000",
                "--drain-timeout", "1000", "--request-timeout", "20000", "--stream-idle-timeout", "300000",
                "--max-stream-duration", "600000", "--max-headers-count", "80", "--max-request-headers-kb", "60",
                "--headers-with-underscores", "reject", "--upstream-max-requests-per-connection", "1000",
                "--upstream-max-connection-duration", "60000", "--upstream-drain-timeout", "2000").bootstrap();
        for (int version = 1; version <= 3; version++) {
            assertEquals(Arrays.asList(10, Duration.ofMinutes(2), Duration.ofSeconds(1), Duration.ofSeconds(20),
                    Duration.ofMinutes(5), Duration.ofMinutes(10), 80, 60, HeadersWithUnderscoresAction.REJECT_REQUEST),
                    BootstrapView.effectiveLimits(b, version), "HTTP/" + version);
        }
        assertEquals(List.of(1000, Duration.ofMinutes(1), Duration.ofSeconds(2)), BootstrapView.upstreamConnectionLimits(b));
        assertEquals(HeadersWithUnderscoresAction.DROP_HEADER, BootstrapView.effectiveLimits(
                parse("--headers-with-underscores", "drop").bootstrap(), 2).get(8));
        assertEquals(HeadersWithUnderscoresAction.ALLOW, BootstrapView.effectiveLimits(
                parse("--headers-with-underscores", "reject", "--headers-with-underscores", "allow").bootstrap(), 3).get(8),
                "the last flag wins");

        // Without flags: Envoy's protective header count and drain timeout, every other limit off.
        assertEquals(Arrays.asList(0, Duration.ZERO, Duration.ofSeconds(5), Duration.ZERO, null, Duration.ZERO, 100, 0,
                HeadersWithUnderscoresAction.ALLOW), BootstrapView.effectiveLimits(parse().bootstrap(), 2));
        assertEquals(0, BootstrapView.effectiveLimits(parse("--littleproxy-compat").bootstrap(), 1).get(6),
                "no header count limit with LittleProxy's preset");
        assertEquals(List.of(0, Duration.ZERO, Duration.ofSeconds(5)), BootstrapView.upstreamConnectionLimits(parse().bootstrap()));
    }

    @Test
    void aProtocolPolicyLimitReachesOnlyItsProtocol() throws IOException {
        HttpProxyServerBootstrap b = parse("--http2-policy", "max_headers_count=50").bootstrap();
        assertEquals(50, BootstrapView.effectiveLimits(b, 2).get(6));
        assertEquals(100, BootstrapView.effectiveLimits(b, 1).get(6));
        assertEquals(100, BootstrapView.effectiveLimits(b, 3).get(6));
        HttpProxyServerBootstrap layered = parse("--max-headers-count", "70", "--http3-policy",
                "stream_idle_timeout=0,headers_with_underscores_action=drop_header,max_request_headers_kb=8192").bootstrap();
        assertEquals(Arrays.asList(70, Duration.ZERO, 8192, HeadersWithUnderscoresAction.DROP_HEADER),
                pick(BootstrapView.effectiveLimits(layered, 3), 6, 4, 7, 8));
        assertEquals(Arrays.asList(70, null, 0, HeadersWithUnderscoresAction.ALLOW),
                pick(BootstrapView.effectiveLimits(layered, 2), 6, 4, 7, 8));
    }

    private static List<Object> pick(List<Object> values, int... indexes) {
        List<Object> picked = new ArrayList<>();
        for (int i : indexes) picked.add(values.get(i));
        return picked;
    }

    @Test
    void connectionStreamAndHeaderLimitFlagsRefuseBadValues() {
        for (String flag : List.of("--max-requests-per-connection", "--max-connection-duration", "--drain-timeout",
                "--request-timeout", "--stream-idle-timeout", "--max-stream-duration", "--max-headers-count",
                "--max-request-headers-kb", "--upstream-max-requests-per-connection", "--upstream-max-connection-duration",
                "--upstream-drain-timeout")) {
            assertThrows(IllegalArgumentException.class, () -> parse(flag, "-1"), flag + " -1");
            assertThrows(IllegalArgumentException.class, () -> parse(flag, "soon"), flag + " soon");
            assertThrows(IllegalArgumentException.class, () -> parse(flag), flag + " without a value");
        }
        assertThrows(IllegalArgumentException.class, () -> parse("--max-request-headers-kb", "0"));
        assertThrows(IllegalArgumentException.class, () -> parse("--max-request-headers-kb", "8193"));
        assertThrows(IllegalArgumentException.class, () -> parse("--headers-with-underscores", "ignore"));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> parse("--http2-policy", "max_headers_count=-1"));
        assertTrue(e.getMessage().contains("--http2-policy"), e.getMessage());
    }

    @Test
    void socketBufferSizesAreUnsetByDefaultAndSetByFlags() throws IOException {
        assertEquals(List.of(0, 0, 0, 0), BootstrapView.socketBuffers(parse().bootstrap()));
        assertEquals(List.of(65536, 32768, 16384, 8192), BootstrapView.socketBuffers(parse(
                "--socket-upstream-receive-buffer", "65536", "--socket-upstream-send-buffer", "32768",
                "--socket-client-receive-buffer", "16384", "--socket-client-send-buffer", "8192").bootstrap()));
        assertEquals(List.of(0, 0, 0, 4096),
                BootstrapView.socketBuffers(parse("--socket-client-send-buffer", "4096").bootstrap()));
    }

    @Test
    void connectionLimitsAreOffByDefaultAndSetByFlags() throws IOException {
        assertEquals(List.of(0, 0), BootstrapView.downstreamConnectionLimits(parse().bootstrap()));
        assertEquals(List.of(1000, 20), BootstrapView.downstreamConnectionLimits(parse(
                "--global-downstream-max-connections", "1000", "--max-connections-per-client", "20").bootstrap()));
        assertEquals(List.of(0, 5), BootstrapView.downstreamConnectionLimits(parse(
                "--max-connections-per-client", "5").bootstrap()));
    }

    @Test
    void connectionLimitsMustBeNonNegativeNumbers() {
        for (String flag : List.of("--global-downstream-max-connections", "--max-connections-per-client")) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse(flag, "-1"), flag);
            assertTrue(e.getMessage().contains(flag), e.getMessage());
            assertThrows(IllegalArgumentException.class, () -> parse(flag, "many"), flag + " many");
            assertThrows(IllegalArgumentException.class, () -> parse(flag), flag + " without a value");
        }
    }

    @Test
    void connectionLimitsCanComeFromProperties(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("limits.properties");
        Files.writeString(props, """
                global_downstream_max_connections=500
                max_connections_per_client=8
                """);
        assertEquals(List.of(500, 8), BootstrapView.downstreamConnectionLimits(parse("--config", props.toString()).bootstrap()));
        assertEquals(List.of(0, 8), BootstrapView.downstreamConnectionLimits(parse("--config", props.toString(),
                "--global-downstream-max-connections", "0").bootstrap()), "flags override the file");
        Files.writeString(props, "max_connections_per_client=-3\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "global_downstream_max_connections=lots\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
    }

    @Test
    void socketBufferSizesMustBeNonNegativeNumbers() {
        for (String flag : List.of("--socket-upstream-receive-buffer", "--socket-upstream-send-buffer",
                "--socket-client-receive-buffer", "--socket-client-send-buffer")) {
            assertThrows(IllegalArgumentException.class, () -> parse(flag, "-1"), flag + " -1");
            assertThrows(IllegalArgumentException.class, () -> parse(flag, "big"), flag + " big");
            assertThrows(IllegalArgumentException.class, () -> parse(flag), flag + " without a value");
        }
    }

    @Test
    void socketBufferSizesCanComeFromProperties(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("buffers.properties");
        Files.writeString(props, """
                socket_upstream_receive_buffer=65536
                socket_upstream_send_buffer=32768
                socket_client_receive_buffer=16384
                socket_client_send_buffer=8192
                """);
        assertEquals(List.of(65536, 32768, 16384, 8192),
                BootstrapView.socketBuffers(parse("--config", props.toString()).bootstrap()));
        assertEquals(List.of(0, 0, 0, 1),
                BootstrapView.socketBuffers(parse("--config", props.toString(), "--socket-upstream-receive-buffer", "0",
                        "--socket-upstream-send-buffer", "0", "--socket-client-receive-buffer", "0",
                        "--socket-client-send-buffer", "1").bootstrap()), "flags override the file");
        Files.writeString(props, "socket_client_send_buffer=-5\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "socket_upstream_receive_buffer=lots\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
    }

    @Test
    void proxyAliasAndTimeoutsReachTheRunningServer() throws IOException {
        HttpServer origin = origin(echo());
        HttpProxyServer proxy = launch("--port", "0", "--proxy-alias", "via-flag", "--idle-timeout", "9",
                "--connect-timeout", "4321");
        assertEquals(Duration.ofSeconds(9), proxy.getIdleConnectionTimeout());
        assertEquals(4321, proxy.getConnectTimeout());
        assertEquals(List.of("1.1 via-flag"), echoedHeader(get(client(proxy), url(origin, "/")).body(), "via"));
    }

    @Test
    void transparentProxyAddsNoVia() throws IOException {
        HttpServer origin = origin(echo());
        HttpProxyServer proxy = launch("--port", "0", "--transparent");
        String body = get(client(proxy), url(origin, "/")).body();
        assertTrue(echoedHeader(body, "via").isEmpty(), body);
    }

    @Test
    void throttleSetsBothRates() throws IOException {
        BootstrapView v = view("--throttle", "1000", "2000");
        assertEquals(1000, v.readThrottle());
        assertEquals(2000, v.writeThrottle());
        HttpProxyServer proxy = launch("--port", "0", "--throttle", "3000", "4000");
        assertEquals(List.of(3000L, 4000L), List.of(BootstrapView.currentThrottle(proxy)[0],
                BootstrapView.currentThrottle(proxy)[1]));
    }

    @Test
    void chainedProxyBackoffTakesTheInitialAndOptionalMaximum(@TempDir Path dir) throws IOException {
        assertEquals(List.of(Duration.ofMillis(100), Duration.ofMillis(2000)),
                backoff("--chained-proxy-backoff", "100:2000"));
        assertEquals(List.of(Duration.ofMillis(250), Duration.ofMillis(2000)),
                backoff("--chained-proxy-backoff", "250"), "the maximum defaults to 8 x the initial wait");
        assertEquals(List.of(Duration.ofMillis(300), Duration.ofMillis(300)),
                backoff("--chained-proxy-backoff", "300:300"), "a maximum equal to the initial is a fixed wait");
        assertEquals(Arrays.asList(null, null), backoff(), "off by default");
        assertEquals(Arrays.asList(null, null), backoff("--chained-proxy-backoff", "0"));

        // The flag overrides the properties file, including turning its backoff off.
        Path props = dir.resolve("backoff.properties");
        Files.writeString(props, "chained_proxy_backoff_initial_ms=50\nchained_proxy_backoff_max_ms=60\n");
        assertEquals(List.of(Duration.ofMillis(50), Duration.ofMillis(60)), backoff("--config", props.toString()));
        assertEquals(List.of(Duration.ofMillis(10), Duration.ofMillis(80)),
                backoff("--chained-proxy-backoff", "10", "--config", props.toString()));
        assertEquals(Arrays.asList(null, null),
                backoff("--config", props.toString(), "--chained-proxy-backoff", "0"));

        HttpProxyServer proxy = launch("--port", "0", "--chained-proxy-backoff", "100:700");
        assertEquals(List.of(Duration.ofMillis(100), Duration.ofMillis(700)),
                List.of(BootstrapView.chainedProxyBackoff(proxy)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"soon", "100:later", ":100", "100:", "1e3", "-5", "100:-1", "0:500", "500:100"})
    void badChainedProxyBackoffValuesNameTheOption(String value) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> parse("--chained-proxy-backoff", value));
        assertTrue(e.getMessage().startsWith("--chained-proxy-backoff "), e.getMessage());
        assertTrue(e.getMessage().contains(value.equals("500:100") ? "below the initial" : value), e.getMessage());
    }

    @Test
    void chainedProxyBackoffErrorsAreExplained() {
        assertEquals("--chained-proxy-backoff needs a number, got: 1s",
                assertThrows(IllegalArgumentException.class, () -> parse("--chained-proxy-backoff", "1s")).getMessage());
        assertEquals("--chained-proxy-backoff needs a non-negative number, got: -5",
                assertThrows(IllegalArgumentException.class, () -> parse("--chained-proxy-backoff", "-5")).getMessage());
        assertEquals("--chained-proxy-backoff maximum 100 ms is below the initial 500 ms",
                assertThrows(IllegalArgumentException.class, () -> parse("--chained-proxy-backoff", "500:100"))
                        .getMessage());
        assertEquals("--chained-proxy-backoff 0 turns the backoff off and takes no maximum, got: 0:500",
                assertThrows(IllegalArgumentException.class, () -> parse("--chained-proxy-backoff", "0:500"))
                        .getMessage());
    }

    @Test
    void deterministicChainedProxyBackoffHasNoJitter(@TempDir Path dir) throws IOException {
        assertEquals(RetryBackoff.exponential(Duration.ofMillis(100), Duration.ofMillis(2000)),
                backoffPolicy("--chained-proxy-backoff-deterministic", "100:2000"));
        assertEquals(RetryBackoff.exponential(Duration.ofMillis(250), Duration.ofMillis(2000)),
                backoffPolicy("--chained-proxy-backoff-deterministic", "250"));
        assertEquals(RetryBackoff.exponentialWithJitter(Duration.ofMillis(100), Duration.ofMillis(2000)),
                backoffPolicy("--chained-proxy-backoff", "100:2000"));
        assertEquals(RetryBackoff.none(), backoffPolicy("--chained-proxy-backoff-deterministic", "0"));
        assertEquals(RetryBackoff.exponentialWithJitter(Duration.ofMillis(5), Duration.ofMillis(40)),
                backoffPolicy("--chained-proxy-backoff-deterministic", "100", "--chained-proxy-backoff", "5"),
                "the last flag wins");
        assertEquals("--chained-proxy-backoff-deterministic maximum 100 ms is below the initial 500 ms",
                assertThrows(IllegalArgumentException.class,
                        () -> parse("--chained-proxy-backoff-deterministic", "500:100")).getMessage());

        Path props = dir.resolve("backoff.properties");
        Files.writeString(props, "chained_proxy_backoff_initial_ms=50\nchained_proxy_backoff_jitter=false\n");
        assertEquals(RetryBackoff.exponential(Duration.ofMillis(50), Duration.ofMillis(400)),
                backoffPolicy("--config", props.toString()));
        assertEquals(RetryBackoff.exponentialWithJitter(Duration.ofMillis(10), Duration.ofMillis(80)),
                backoffPolicy("--config", props.toString(), "--chained-proxy-backoff", "10"),
                "the flag overrides the file's jitter setting too");
    }

    private RetryBackoff backoffPolicy(String... args) throws IOException {
        return BootstrapView.chainedProxyBackoffPolicy(parse(args).bootstrap());
    }

    private List<Duration> backoff(String... args) throws IOException {
        return Arrays.asList(BootstrapView.chainedProxyBackoff(parse(args).bootstrap()));
    }

    // --- PROXY protocol ------------------------------------------------------------------------

    @Test
    void proxyProtocolFlags() throws IOException {
        assertTrue(view("--accept-proxy-protocol").acceptProxyProtocol());
        assertTrue(view("--send-proxy-protocol").sendProxyProtocol());
    }

    @Test
    void acceptProxyProtocolRequiresTheHeader() throws IOException {
        HttpServer origin = origin(TestSupport.fixed(200, "ok"));
        HttpProxyServer proxy = launch("--port", "0", "--accept-proxy-protocol");
        String request = "GET " + url(origin, "/") + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        assertFalse(TestSupport.rawExchange(proxy.getListenAddress(), request).startsWith("HTTP/1.1 200"));
        String withHeader = TestSupport.rawExchange(proxy.getListenAddress(),
                "PROXY TCP4 192.0.2.1 127.0.0.1 5555 80\r\n" + request);
        assertTrue(withHeader.startsWith("HTTP/1.1 200"), withHeader);
    }

    @Test
    void sendProxyProtocolPrefixesServerConnections() throws Exception {
        AtomicReference<String> seen = new AtomicReference<>();
        try (TestSupport.RawServer raw = TestSupport.rawServer(s -> {
            seen.set(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        })) {
            HttpProxyServer proxy = launch("--port", "0", "--send-proxy-protocol");
            assertEquals("ok", get(client(proxy), "http://127.0.0.1:" + raw.port() + "/").body());
            assertTrue(seen.get().startsWith("PROXY TCP4 127.0.0.1 127.0.0.1 "), seen.get());
        }
    }

    // --- upstream proxies ----------------------------------------------------------------------

    @Test
    void upstreamProxyFlagsBuildTheRoutes() throws IOException {
        BootstrapView v = view("--upstream-proxy", "http://alice:s3cret@127.0.0.1:3128",
                "--upstream-https-proxy", "socks5://127.0.0.1:1080", "--no-proxy", "internal.test,.corp");
        ChainedProxyManager manager = v.chainProxyManager();
        assertInstanceOf(UpstreamProxyManager.class, manager);

        ChainedProxy http = route(manager, HttpMethod.GET, "http://example.com/").get(0);
        assertEquals("127.0.0.1", http.getChainedProxyAddress().getHostString());
        assertEquals(3128, http.getChainedProxyAddress().getPort());
        assertEquals(ChainedProxyType.HTTP, http.getChainedProxyType());
        assertEquals("alice", http.getUsername());
        assertEquals("s3cret", http.getPassword());

        ChainedProxy https = route(manager, HttpMethod.CONNECT, "example.com:443").get(0);
        assertEquals(ChainedProxyType.SOCKS5, https.getChainedProxyType());
        assertEquals(1080, https.getChainedProxyAddress().getPort());

        assertEquals(List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION),
                route(manager, HttpMethod.GET, "http://internal.test/"));
        assertEquals(List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION),
                route(manager, HttpMethod.CONNECT, "www.corp:443"));
    }

    @Test
    void httpsUpstreamDefaultsToTheHttpOne() throws IOException {
        ChainedProxyManager manager = view("--upstream-https-proxy", "http://127.0.0.1:3129").chainProxyManager();
        assertEquals(3129, route(manager, HttpMethod.CONNECT, "example.com:443").get(0).getChainedProxyAddress().getPort());
        assertEquals(List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION),
                route(manager, HttpMethod.GET, "http://example.com/"), "no plain-HTTP upstream was given");
        assertNull(view("--no-proxy", "example.com").chainProxyManager(), "--no-proxy alone configures nothing");
    }

    @Test
    void envProxyFollowsTheEnvironmentAndExplicitFlagsWin() throws IOException {
        boolean envHasProxy = UpstreamProxyManager.fromEnvironment(System.getenv()) != null;
        assertEquals(envHasProxy, view("--env-proxy").chainProxyManager() != null);
        ChainedProxyManager explicit = view("--env-proxy", "--upstream-proxy", "http://127.0.0.1:3130").chainProxyManager();
        assertEquals(3130, route(explicit, HttpMethod.GET, "http://example.com/").get(0).getChainedProxyAddress().getPort());
    }

    @Test
    void launchedProxyChainsThroughTheUpstreamExceptForNoProxyHosts() throws IOException {
        HttpServer origin = origin(echo());
        AtomicInteger upstreamRequests = new AtomicInteger();
        HttpProxyServer upstream = MicroProxy.bootstrap().withPort(0).withProxyAlias("upstream")
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext ctx, org.microproxy.http.HttpRequest req) {
                        upstreamRequests.incrementAndGet();
                    }
                }).start();
        servers.add(upstream);
        HttpProxyServer proxy = launch("--port", "0", "--upstream-proxy",
                "http://127.0.0.1:" + upstream.getListenAddress().getPort(), "--no-proxy", "localhost");
        HttpClient client = client(proxy);

        assertEquals(200, get(client, url(origin, "/chained")).statusCode());
        assertEquals(1, upstreamRequests.get());
        assertEquals(200, get(client, TestSupport.localhostUrl(origin, "/direct")).statusCode());
        assertEquals(1, upstreamRequests.get(), "localhost is reached directly");
    }

    @Test
    void anH2cUpstreamProxyIsSpokenToInHttp2() throws IOException {
        ChainedProxy h2 = route(view("--upstream-proxy", "h2://alice:s3cret@127.0.0.1:8443").chainProxyManager(),
                HttpMethod.GET, "http://example.com/").get(0);
        assertTrue(h2.http2());
        assertTrue(h2.requiresEncryption());

        HttpServer origin = origin(echo());
        List<String> versions = new CopyOnWriteArrayList<>();
        HttpProxyServer upstream = MicroProxy.bootstrap().withPort(0).withProxyAlias("upstream")
                .withHttp2Cleartext(true)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext ctx, org.microproxy.http.HttpRequest req) {
                        versions.add(req.method() + " " + req.protocolVersion().text());
                    }
                }).start();
        servers.add(upstream);
        HttpProxyServer proxy = launch("--port", "0", "--upstream-proxy",
                "h2c://127.0.0.1:" + upstream.getListenAddress().getPort());
        assertEquals(200, get(client(proxy), url(origin, "/h2c")).statusCode());
        assertEquals(List.of("GET HTTP/2.0"), versions);
    }

    // --- DNS, logging, pool --------------------------------------------------------------------

    @Test
    void dnssecLoggingAndPoolFlags() throws IOException {
        assertInstanceOf(DnssecHostResolver.class, view("--dnssec").serverResolver());
        assertInstanceOf(DnssecHostResolver.class, view("--dnssec-resolver", "9.9.9.9,1.1.1.1").serverResolver(),
                "--dnssec-resolver implies --dnssec");

        List<ActivityTracker> trackers = view("--activity-log-format", "json").activityTrackers();
        assertEquals(1, trackers.size());
        assertEquals(LogFormat.JSON, ((ActivityLogger) trackers.get(0)).getLogFormat(), "case-insensitive");
        assertEquals(2, view("--activity-log-format", "CLF", "--activity-log-format", "W3C").activityTrackers().size());
        assertEquals(LogFormat.ENVOY, ((ActivityLogger) view("--activity-log-format", "envoy").activityTrackers().get(0))
                .getLogFormat());

        // --access-log-format alone writes to the System.Logger, in a preset or a format string.
        ActivityLogger access = (ActivityLogger) view("--access-log-format", "%RESPONSE_CODE%").activityTrackers().get(0);
        assertEquals("%RESPONSE_CODE%", access.format().toString());
        assertEquals(LogFormat.SQUID.formatter(),
                ((ActivityLogger) view("--access-log-format", "squid").activityTrackers().get(0)).format());
        ActivityLogger json = (ActivityLogger) view("--access-log-json", "{\"code\":\"%RESPONSE_CODE%\"}")
                .activityTrackers().get(0);
        assertTrue(json.format().isJson());
        // Envoy's default format without one.
        ActivityLogger filtered = (ActivityLogger) view("--access-log-filter", "status>=500", "--access-log-filter",
                "not_health_check").activityTrackers().get(0);
        assertEquals(LogFormat.ENVOY, filtered.getLogFormat());
        assertNotNull(filtered.filter());

        assertTrue(view("--shared-pool").sharedServerConnectionPool());
    }

    @Test
    void sharedPoolFlagEnablesPoolMetrics() throws IOException {
        assertNull(launch("--port", "0").getServerConnectionPoolMetrics());
        assertNotNull(launch("--port", "0", "--shared-pool").getServerConnectionPoolMetrics());
    }

    // --- cache and WARC ------------------------------------------------------------------------

    @Test
    void cacheFlags(@TempDir Path dir) throws IOException {
        BootstrapView memory = view("--cache-memory", "2");
        assertInstanceOf(MemoryCacheStore.class, memory.httpCache().store());
        assertFalse(memory.httpCache().isOffline());

        BootstrapView disk = view("--cache-dir", dir.resolve("c").toString(), "--cache-size", "5", "--offline");
        assertInstanceOf(DiskCacheStore.class, disk.httpCache().store());
        assertTrue(disk.httpCache().isOffline());
        assertTrue(console.toString(StandardCharsets.UTF_8).contains("(offline: answering only from the cache)"));

        assertInstanceOf(DiskCacheStore.class,
                view("--cache-memory", "2", "--cache-dir", dir.resolve("d").toString()).httpCache().store(),
                "the disk cache wins when both are given");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse("--offline"));
        assertEquals("--offline needs --cache-dir or --cache-memory", e.getMessage());
    }

    @Test
    void memoryCacheAnswersRepeatRequests() throws IOException {
        AtomicInteger hits = new AtomicInteger();
        HttpServer origin = origin(exchange -> {
            byte[] body = ("hit " + hits.incrementAndGet()).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Cache-Control", "max-age=60");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        HttpProxyServer proxy = launch("--port", "0", "--cache-memory", "1");
        assertTrue(console.toString(StandardCharsets.UTF_8).contains("Caching in memory"));
        assertEquals("hit 1", get(client(proxy), url(origin, "/c")).body());
        assertEquals("hit 1", get(client(proxy), url(origin, "/c")).body());
        assertEquals(1, hits.get());
    }

    @Test
    void warcDirRecordsExchanges(@TempDir Path dir) throws Exception {
        Path warcDir = dir.resolve("warc");
        Launcher.Parsed parsed = parse("--port", "0", "--warc-dir", warcDir.toString());
        assertEquals(1, parsed.resources().size());
        WarcRecorder recorder = assertInstanceOf(WarcRecorder.class, parsed.resources().get(0));
        assertSame(recorder, parsed.bootstrap().getFiltersSource(), "the recorder runs as the (only) filter");
        assertTrue(console.toString(StandardCharsets.UTF_8).contains("Recording WARC files in"));

        HttpServer origin = origin(TestSupport.fixed(200, "archived"));
        HttpProxyServer proxy = parsed.bootstrap().start();
        servers.add(proxy);
        assertEquals("archived", get(client(proxy), url(origin, "/w")).body());
        for (int i = 0; i < 100 && recorder.recordedExchanges() == 0; i++) {
            Thread.sleep(20);
        }
        assertEquals(1, recorder.recordedExchanges());
        try (var files = Files.list(warcDir)) {
            assertTrue(files.anyMatch(f -> f.getFileName().toString().contains(".warc")), "a WARC file exists");
        }
    }

    @Test
    void logHttpInstallsAnHttpLoggerFirstAmongTheFilters(@TempDir Path dir) throws IOException {
        HttpLogger body = assertInstanceOf(HttpLogger.class, view("--log-http", "BODY").filtersSource());
        assertEquals(HttpLogger.Level.BODY, body.level());
        assertEquals(HttpLogger.Format.TEXT, body.format());
        assertTrue(console.toString(StandardCharsets.UTF_8)
                .contains("Logging requests and responses (body) to the System.Logger org.microproxy.http"));

        HttpLogger json = assertInstanceOf(HttpLogger.class, view("--log-http-json").filtersSource());
        assertEquals(HttpLogger.Level.HEADERS, json.level(), "JSON alone logs headers");
        assertEquals(HttpLogger.Format.JSON, json.format());
        assertEquals(HttpLogger.Level.BASIC,
                ((HttpLogger) view("--log-http-json", "--log-http", "basic").filtersSource()).level());

        HttpFiltersChain chain = assertInstanceOf(HttpFiltersChain.class,
                view("--warc-dir", dir.resolve("warc").toString(), "--log-http", "headers").filtersSource());
        assertInstanceOf(HttpLogger.class, chain.sources().get(0));
        assertInstanceOf(WarcRecorder.class, chain.sources().get(1));

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse("--log-http", "loud"));
        assertEquals("unknown --log-http: loud; expected basic, headers or body", e.getMessage());
    }

    @Test
    void logHttpViewRendersBodiesThroughContentViews(@TempDir Path dir) throws IOException {
        HttpLogger logger = assertInstanceOf(HttpLogger.class, view("--log-http-view", "auto").filtersSource());
        assertEquals(HttpLogger.Level.BODY, logger.level(), "views alone log bodies");
        assertEquals(ContentViews.AUTO, logger.contentView());
        assertNotNull(logger.contentViews());
        assertTrue(console.toString(StandardCharsets.UTF_8).contains("(body, content views)"));

        logger = assertInstanceOf(HttpLogger.class, view("--log-http", "headers", "--log-http-view", "GRPC").filtersSource());
        assertEquals(HttpLogger.Level.HEADERS, logger.level());
        assertEquals("grpc", logger.contentView());
        assertThrows(IllegalArgumentException.class, () -> parse("--log-http-view", "nope"));

        // A descriptor set turns views on, with its types.
        Path desc = dir.resolve("types.desc");
        try (var in = LauncherTest.class.getResourceAsStream("/org/microproxy/contentviews/tiny.desc")) {
            Files.write(desc, in.readAllBytes());
        }
        logger = assertInstanceOf(HttpLogger.class, view("--proto-descriptors", desc.toString()).filtersSource());
        assertEquals(ContentViews.AUTO, logger.contentView());
        assertTrue(logger.contentViews().schema().message("shop.Order").isPresent());
        assertThrows(IOException.class, () -> parse("--proto-descriptors", dir.resolve("missing.desc").toString()));

        // And in a properties file.
        Path props = dir.resolve("views.properties");
        Files.writeString(props, "log_http=body\nlog_http_view=msgpack\nproto_descriptors=" + desc.toString().replace("\\", "/")
                + "\n");
        logger = assertInstanceOf(HttpLogger.class, view("--config", props.toString()).filtersSource());
        assertEquals("msgpack", logger.contentView());
        assertTrue(logger.contentViews().schema().message("shop.Order").isPresent());
        // A flag keeps the file's views.
        logger = assertInstanceOf(HttpLogger.class, view("--config", props.toString(), "--log-http", "headers")
                .filtersSource());
        assertEquals("msgpack", logger.contentView());
        Files.writeString(props, "log_http=body\nlog_http_view=nope\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
    }

    @Test
    void logHttpWritesToTheSystemLogger() throws Exception {
        java.util.logging.Logger jul = java.util.logging.Logger.getLogger(HttpLogger.LOGGER_NAME);
        List<String> records = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                records.add(r.getLevel() + " " + r.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        // The tests' logging.properties only lets warnings through: turn this logger on, as a
        // java.util.logging configuration with "org.microproxy.http.level = INFO" would.
        java.util.logging.Level level = jul.getLevel();
        boolean parents = jul.getUseParentHandlers();
        jul.setLevel(java.util.logging.Level.INFO);
        jul.setUseParentHandlers(false);
        jul.addHandler(handler);
        try {
            HttpServer origin = origin(TestSupport.fixed(200, "logged"));
            HttpProxyServer proxy = launch("--port", "0", "--log-http", "headers");
            assertEquals("logged", get(client(proxy), url(origin, "/l")).body());
            for (int i = 0; i < 200 && records.size() < 2; i++) Thread.sleep(10);
            assertEquals(2, records.size(), records.toString());
            assertTrue(records.get(0).startsWith("INFO [conn "), records.get(0));
            assertTrue(records.get(0).contains("--> GET http://127.0.0.1:"), records.get(0));
            assertTrue(records.get(1).contains("<-- 200 OK "), records.get(1));
        } finally {
            jul.removeHandler(handler);
            jul.setLevel(level);
            jul.setUseParentHandlers(parents);
        }
    }

    // --- MITM ----------------------------------------------------------------------------------

    @Test
    void mitmFlagsLoadOrCreateTheCa(@TempDir Path dir) throws IOException {
        Path ca = dir.resolve("my-ca.p12");
        BootstrapView v = view("--mitm", "--mitm-ca", ca.toString(), "--mitm-ca-password", "pw1");
        CertificateAuthorityMitmManager mitm = assertInstanceOf(CertificateAuthorityMitmManager.class, v.mitmManager());
        assertTrue(Files.isRegularFile(dir.resolve("my-ca.pem")));
        assertTrue(console.toString(StandardCharsets.UTF_8).contains("trust the CA certificate in"));
        // The same CA comes back on the next start, under its password only.
        CertificateAuthority reloaded = CertificateAuthority.load(ca, "pw1".toCharArray());
        assertEquals(mitm.getCertificateAuthority().getCertificate(), reloaded.getCertificate());
        assertEquals(reloaded.getCertificate(),
                ((CertificateAuthorityMitmManager) view("--mitm", "--mitm-ca", ca.toString(), "--mitm-ca-password", "pw1")
                        .mitmManager()).getCertificateAuthority().getCertificate());
        assertThrows(IOException.class, () -> CertificateAuthority.load(ca, "wrong".toCharArray()));
        assertNull(view("--mitm-ca", ca.toString(), "--mitm-trust-all").mitmManager(), "the CA options need --mitm");
    }

    @Test
    void mitmTrustAllAcceptsUntrustedServers(@TempDir Path dir) throws IOException {
        CertificateAuthority unknownCa = CertificateAuthority.generate("Nobody Trusts Me");
        HttpsServer secure = TestSupport.httpsOrigin(unknownCa.serverContext("127.0.0.1"), TestSupport.fixed(200, "inside"));
        closeables.add(() -> secure.stop(0));
        Path ca = dir.resolve("ca.p12");

        HttpProxyServer strict = launch("--port", "0", "--mitm", "--mitm-ca", ca.toString());
        CertificateAuthority launcherCa = CertificateAuthority.load(ca, "microproxy".toCharArray());
        assertEquals(502, get(client(strict, launcherCa.clientContext()), url(secure, "/")).statusCode(),
                "the real server's certificate is validated by default");

        HttpProxyServer trusting = launch("--port", "0", "--mitm", "--mitm-ca", ca.toString(), "--mitm-trust-all");
        var response = get(client(trusting, launcherCa.clientContext()), url(secure, "/"));
        assertEquals(200, response.statusCode());
        assertEquals("inside", response.body());
    }

    // --- properties file -----------------------------------------------------------------------

    @Test
    void configFileIsReadAndFlagsOverrideIt(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("p.properties");
        Files.writeString(props, """
                name=from-file
                port=0
                proxy_alias=file-alias
                idle_connection_timeout=12
                """);
        BootstrapView fromFile = view("--config", props.toString());
        assertEquals("from-file", fromFile.name());
        assertEquals("file-alias", fromFile.proxyAlias());
        assertEquals(Duration.ofSeconds(12), fromFile.idleConnectionTimeout());

        // Flags override the file, wherever --config appears.
        assertEquals("flag-alias", view("--config", props.toString(), "--proxy-alias", "flag-alias").proxyAlias());
        BootstrapView before = view("--proxy-alias", "flag-alias", "--idle-timeout", "3", "--config", props.toString());
        assertEquals("flag-alias", before.proxyAlias());
        assertEquals(Duration.ofSeconds(3), before.idleConnectionTimeout());
        assertEquals("from-file", before.name());
    }

    @Test
    void propertiesCoverTheCommandLineOptions(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("all.properties");
        Files.writeString(props, """
                name=props
                address=127.0.0.1:9123
                transparent=true
                idle_connection_timeout=7
                connect_timeout=777
                proxy_alias=p-alias
                throttle_read_bytes_per_second=1111
                throttle_write_bytes_per_second=2222
                allow_proxy_protocol=true
                send_proxy_protocol=on
                upstream_proxy=http://127.0.0.1:3131
                upstream_https_proxy=socks4://127.0.0.1:1081
                no_proxy=skip.test
                upstream_fallback_to_direct=1
                dnssec=true
                activity_log_format=ltsv
                use_shared_server_connection_pool=true
                cache_dir=%s
                cache_max_mb=3
                offline=true
                max_initial_line_length=1000
                max_header_size=2000
                max_chunk_size=3000
                nic=127.0.0.1
                allow_requests_to_origin_server=true
                originate_tls=false
                """.formatted(dir.resolve("cache").toString().replace("\\", "\\\\")));
        BootstrapView v = view("--config", props.toString());
        assertEquals("props", v.name());
        assertEquals(new InetSocketAddress("127.0.0.1", 9123), v.address());
        assertTrue(v.transparent());
        assertEquals(Duration.ofSeconds(7), v.idleConnectionTimeout());
        assertEquals(777, v.connectTimeoutMs());
        assertEquals("p-alias", v.proxyAlias());
        assertEquals(1111, v.readThrottle());
        assertEquals(2222, v.writeThrottle());
        assertTrue(v.acceptProxyProtocol());
        assertTrue(v.sendProxyProtocol());
        List<ChainedProxy> plain = route(v.chainProxyManager(), HttpMethod.GET, "http://example.com/");
        assertEquals(3131, plain.get(0).getChainedProxyAddress().getPort());
        assertEquals(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, plain.get(1), "upstream_fallback_to_direct");
        assertEquals(ChainedProxyType.SOCKS4,
                route(v.chainProxyManager(), HttpMethod.CONNECT, "example.com:443").get(0).getChainedProxyType());
        assertEquals(List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION),
                route(v.chainProxyManager(), HttpMethod.GET, "http://skip.test/"));
        assertInstanceOf(DnssecHostResolver.class, v.serverResolver());
        assertEquals(LogFormat.LTSV, ((ActivityLogger) v.activityTrackers().get(0)).getLogFormat());
        assertTrue(v.sharedServerConnectionPool());
        assertInstanceOf(DiskCacheStore.class, v.httpCache().store());
        assertTrue(v.httpCache().isOffline());
        assertEquals(1000, v.maxInitialLineLength());
        assertEquals(2000, v.maxHeaderSize());
        assertEquals(3000, v.maxChunkSize());
        assertEquals(new InetSocketAddress("127.0.0.1", 0), v.networkInterface());
        assertTrue(v.allowRequestToOriginServer());
        assertFalse(BootstrapView.tlsOrigination(parse("--config", props.toString()).bootstrap()));
    }

    @Test
    void addressPropertyMayAskForAnyFreePort(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("ephemeral.properties");
        Files.writeString(props, "address=127.0.0.1:0\n");
        HttpProxyServer proxy = launch("--config", props.toString());
        assertEquals("127.0.0.1", proxy.getListenAddress().getAddress().getHostAddress());
        assertTrue(proxy.getListenAddress().getPort() > 0);

        Files.writeString(props, "address=[::1]:0\n");
        InetSocketAddress v6 = view("--config", props.toString()).address();
        assertEquals(0, v6.getPort());
        assertTrue(v6.getAddress().isLoopbackAddress() && v6.getAddress().getAddress().length == 16, v6.toString());

        Files.writeString(props, "address=127.0.0.1:70000\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
    }

    @Test
    void propertiesForServerModeEnvProxyAndMemoryCache(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("more.properties");
        Files.writeString(props, """
                port=0
                allow_local_only=false
                use_env_proxy=true
                cache_memory_mb=2
                cache_max_entry_mb=1
                """);
        BootstrapView v = view("--config", props.toString());
        assertFalse(v.allowLocalOnly());
        assertTrue(v.address().getAddress().isAnyLocalAddress());
        assertEquals(UpstreamProxyManager.fromEnvironment(System.getenv()) != null, v.chainProxyManager() != null);
        assertInstanceOf(MemoryCacheStore.class, v.httpCache().store());
    }

    @Test
    void propertiesConfigureTheHttpLoggerAndFlagsOverrideIt(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("log.properties");
        Files.writeString(props, """
                log_http=body
                log_http_format=json
                """);
        HttpLogger logger = assertInstanceOf(HttpLogger.class, view("--config", props.toString()).filtersSource());
        assertEquals(HttpLogger.Level.BODY, logger.level());
        assertEquals(HttpLogger.Format.JSON, logger.format());

        // The flag replaces the file's logger (one logger, not two), keeping the file's format.
        logger = assertInstanceOf(HttpLogger.class,
                view("--config", props.toString(), "--log-http", "basic").filtersSource());
        assertEquals(HttpLogger.Level.BASIC, logger.level());
        assertEquals(HttpLogger.Format.JSON, logger.format());

        Files.writeString(props, "log_http=headers\n");
        logger = assertInstanceOf(HttpLogger.class, view("--config", props.toString()).filtersSource());
        assertEquals(HttpLogger.Format.TEXT, logger.format());
    }

    @Test
    void badPropertyValuesAreRejected(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("bad.properties");
        Files.writeString(props, "connect_timeout=soon\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "activity_log_format=fancy\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "access_log_format=fancy\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "access_log_filter=status>>500\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "access_log_format=clf\naccess_log_json={}\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "log_http=loud\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "log_http=body\nlog_http_format=xml\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "max_header_size=0\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
    }

    // --- concurrency limit ---------------------------------------------------------------------

    @Test
    void maxConcurrentPerClientInstallsALimiterFirst(@TempDir Path dir) throws IOException {
        ConcurrencyLimiter limiter = assertInstanceOf(ConcurrencyLimiter.class,
                view("--max-concurrent-per-client", "3").filtersSource());
        assertEquals(3, limiter.permits());
        assertThrows(IllegalArgumentException.class, () -> parse("--max-concurrent-per-client", "0"));

        Path props = dir.resolve("limit.properties");
        Files.writeString(props, "max_concurrent_per_client=5\nlog_http=basic\n");
        HttpFiltersChain chain = assertInstanceOf(HttpFiltersChain.class, view("--config", props.toString()).filtersSource());
        assertInstanceOf(HttpLogger.class, chain.sources().get(0), "the logger still sees refused requests");
        assertEquals(5, assertInstanceOf(ConcurrencyLimiter.class, chain.sources().get(1)).permits());

        // The flag replaces the file's limiter.
        chain = assertInstanceOf(HttpFiltersChain.class,
                view("--config", props.toString(), "--max-concurrent-per-client", "2").filtersSource());
        List<ConcurrencyLimiter> limiters = chain.sources().stream()
                .filter(ConcurrencyLimiter.class::isInstance).map(ConcurrencyLimiter.class::cast).toList();
        assertEquals(1, limiters.size());
        assertEquals(2, limiters.get(0).permits());
        assertInstanceOf(HttpLogger.class, chain.sources().get(0), "in place of the file's limiter");

        Files.writeString(props, "max_concurrent_per_client=-1\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
    }

    @Test
    void maxConcurrentPerClientRefusesTheExtraRequest() throws Exception {
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicInteger held = new java.util.concurrent.atomic.AtomicInteger();
        HttpServer origin = origin(exchange -> {
            held.incrementAndGet();
            try {
                release.await(20, java.util.concurrent.TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            TestSupport.fixed(200, "ok").handle(exchange);
        });
        HttpProxyServer proxy = launch("--port", "0", "--max-concurrent-per-client", "1");
        var client = client(proxy);
        var first = client.sendAsync(java.net.http.HttpRequest.newBuilder(java.net.URI.create(url(origin, "/a")))
                .build(), java.net.http.HttpResponse.BodyHandlers.ofString());
        try {
            TestSupport.eventually("the first request to reach the origin", () -> held.get() == 1);
            assertEquals(429, get(client, url(origin, "/b")).statusCode());
        } finally {
            release.countDown();
        }
        assertEquals(200, first.get(20, java.util.concurrent.TimeUnit.SECONDS).statusCode());
    }

    @Test
    void compressResponsesInstallsACompressorLast(@TempDir Path dir) throws IOException {
        ResponseCompressor compressor = assertInstanceOf(ResponseCompressor.class,
                view("--compress-responses").filtersSource());
        assertEquals(ResponseCompressor.DEFAULT_MIN_CONTENT_LENGTH, compressor.minContentLength());
        assertEquals(100, assertInstanceOf(ResponseCompressor.class,
                view("--compress-responses", "100").filtersSource()).minContentLength());
        // The length is optional: the next flag is not taken for it.
        HttpFiltersChain chain = assertInstanceOf(HttpFiltersChain.class,
                view("--compress-responses", "--anticache").filtersSource());
        assertInstanceOf(org.microproxy.extras.AntiCache.class, chain.sources().get(0));
        assertEquals(30, assertInstanceOf(ResponseCompressor.class, chain.sources().getLast()).minContentLength());
        assertThrows(IllegalArgumentException.class, () -> parse("--compress-responses", "-1"));
        assertFalse(view("--anticache").filtersSource() instanceof ResponseCompressor);

        Path props = dir.resolve("compress.properties");
        Files.writeString(props, "compress_responses=true\ncompress_responses_min_length=64\nlog_http=basic\n");
        chain = assertInstanceOf(HttpFiltersChain.class, view("--config", props.toString(), "--anticache").filtersSource());
        assertEquals(64, assertInstanceOf(ResponseCompressor.class, chain.sources().getLast()).minContentLength(),
                "the file's compressor, moved after the filters the flags added");
        assertInstanceOf(HttpLogger.class, chain.sources().get(0));

        // The flag replaces the file's compressor.
        chain = assertInstanceOf(HttpFiltersChain.class,
                view("--config", props.toString(), "--compress-responses", "10").filtersSource());
        List<ResponseCompressor> compressors = chain.sources().stream()
                .filter(ResponseCompressor.class::isInstance).map(ResponseCompressor.class::cast).toList();
        assertEquals(1, compressors.size());
        assertEquals(10, compressors.getFirst().minContentLength());
        assertSame(compressors.getFirst(), chain.sources().getLast());

        Files.writeString(props, "compress_responses=false\ncompress_responses_min_length=64\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "compress_responses=true\ncompress_responses_min_length=-5\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
    }

    @Test
    void compressResponsesCompressesThroughTheLaunchedProxy() throws Exception {
        byte[] text = "compress me, compress me, compress me, compress me\n".repeat(100).getBytes(StandardCharsets.UTF_8);
        HttpServer origin = origin(exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "text/html");
            exchange.sendResponseHeaders(200, text.length);
            exchange.getResponseBody().write(text);
            exchange.close();
        });
        HttpProxyServer proxy = launch("--port", "0", "--compress-responses");
        java.net.http.HttpResponse<byte[]> r = client(proxy).send(java.net.http.HttpRequest.newBuilder(
                java.net.URI.create(url(origin, "/page"))).header("Accept-Encoding", "gzip").build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray());
        assertEquals("gzip", r.headers().firstValue("Content-Encoding").orElse(null));
        org.junit.jupiter.api.Assertions.assertArrayEquals(text, org.microproxy.http.HttpBodies.decode("gzip", r.body(), 1 << 20));
    }

    // --- reverse tunnels -----------------------------------------------------------------------

    private static Path file(Path dir, String name, String content) throws IOException {
        return Files.writeString(dir.resolve(name), content);
    }

    private static TunnelPrincipal authenticate(RelayOptions relay, String backend, String token) {
        return relay.authenticator().authenticate(new TunnelHello(backend, "Bearer " + token, null, null));
    }

    @Test
    void relayModeParsesIntoRelayOptions(@TempDir Path dir) throws IOException {
        Path tokens = file(dir, "tunnel-tokens", "notebooks=tok1\ngrafana=tok2\n");
        HttpProxyServerBootstrap b = parse("--reverse", "https://a.test", "--mode", "relay", "--tunnel-tokens",
                tokens.toString(), "--tunnel-port", "0", "--tunnel-path", "/tun/v1", "--tunnel-default-backend",
                "notebooks").bootstrap();
        RelayOptions relay = BootstrapView.relay(b);
        assertNotNull(relay);
        assertNull(BootstrapView.agent(b));
        assertNull(BootstrapView.reverseProxy(b), "a relay has no reverse proxy upstream");
        assertFalse(BootstrapView.socksServer(b));
        assertEquals(0, relay.tunnelPort());
        assertEquals("/tun/v1", relay.tunnelPath());
        assertEquals("notebooks", relay.defaultBackend());
        assertFalse(relay.allowPlaintextForTests());
        assertEquals(java.util.Set.of("notebooks", "grafana"), ((TunnelTokens) relay.authenticator()).backends());
        assertEquals("notebooks", authenticate(relay, "notebooks", "tok1").backend());
        assertNull(authenticate(relay, "notebooks", "tok2"), "a token works for its own backend only");

        RelayOptions defaults = BootstrapView.relay(parse("--mode", "relay", "--tunnel-tokens", tokens.toString())
                .bootstrap());
        assertEquals(-1, defaults.tunnelPort(), "agents use the listener unless --tunnel-port is given");
        assertEquals(RelayOptions.DEFAULT_TUNNEL_PATH, defaults.tunnelPath());
        assertNull(defaults.defaultBackend());
        assertTrue(BootstrapView.relay(parse("--mode", "relay", "--tunnel-tokens", tokens.toString(),
                "--tunnel-allow-plaintext").bootstrap()).allowPlaintextForTests());
    }

    @Test
    void relayRoutesParseFromTheFlagAndTheProperty(@TempDir Path dir) throws IOException {
        String tokens = file(dir, "tunnel-tokens", "notebooks=tok1\ngrafana=tok2\n").toString();
        RelayOptions relay = BootstrapView.relay(parse("--mode", "relay", "--tunnel-tokens", tokens, "--tunnel-routes",
                "host-suffix:.relay.example.com, path-strip:/g/=grafana header").bootstrap());
        assertEquals(List.of(RelayOptions.Route.hostSuffix(".relay.example.com"),
                RelayOptions.Route.pathPrefix("/g", "grafana", true), RelayOptions.Route.header()), relay.routes());
        assertEquals(List.of(), BootstrapView.relay(parse("--mode", "relay", "--tunnel-tokens", tokens).bootstrap())
                .routes());
        java.util.Properties props = new java.util.Properties();
        props.setProperty("mode", "relay");
        props.setProperty("tunnel_tokens", tokens);
        props.setProperty("tunnel_routes", "host:nb.example.com=notebooks");
        assertEquals(List.of(RelayOptions.Route.host("nb.example.com", "notebooks")),
                BootstrapView.relay(BootstrapView.fromProperties(props)).routes());
        assertTrue(assertThrows(IllegalArgumentException.class, () -> parse("--mode", "relay", "--tunnel-tokens",
                tokens, "--tunnel-routes", "path:/nb")).getMessage().startsWith("--tunnel-routes: "));
        assertEquals("--tunnel-routes needs --mode relay", assertThrows(IllegalArgumentException.class,
                () -> parse("--tunnel-routes", "header")).getMessage());
    }

    @Test
    void relaySameListenerParsesFromTheFlagAndTheProperty(@TempDir Path dir) throws IOException {
        String tokens = file(dir, "tunnel-tokens", "notebooks=tok1").toString();
        assertFalse(BootstrapView.relay(parse("--mode", "relay", "--tunnel-tokens", tokens).bootstrap()).sameListener(),
                "agents are taken on the user listener only when asked");
        RelayOptions relay = BootstrapView.relay(parse("--mode", "relay", "--tunnel-tokens", tokens,
                "--tunnel-same-listener").bootstrap());
        assertTrue(relay.sameListener());
        assertEquals(-1, relay.tunnelPort(), "no tunnel port needed with it");
        assertTrue(BootstrapView.relay(parse("--mode", "relay", "--tunnel-tokens", tokens, "--tunnel-port", "0",
                "--tunnel-same-listener").bootstrap()).sameListener(), "both a tunnel port and the listener");
        java.util.Properties props = new java.util.Properties();
        props.setProperty("mode", "relay");
        props.setProperty("tunnel_tokens", tokens);
        props.setProperty("tunnel_same_listener", "true");
        assertTrue(BootstrapView.relay(BootstrapView.fromProperties(props)).sameListener());
        props.setProperty("tunnel_same_listener", "false");
        assertFalse(BootstrapView.relay(BootstrapView.fromProperties(props)).sameListener());
        assertEquals("--tunnel-same-listener needs --mode relay", assertThrows(IllegalArgumentException.class,
                () -> parse("--tunnel-same-listener")).getMessage());
        assertEquals("--tunnel-same-listener is a relay's setting (--mode relay), not an agent's",
                assertThrows(IllegalArgumentException.class, () -> parse("--mode", "agent:https://relay.test",
                        "--tunnel-backend", "notebooks", "--tunnel-same-listener"))
                        .getMessage());
    }

    @Test
    void relayModeErrorsNameTheFlag(@TempDir Path dir) throws IOException {
        String tokens = file(dir, "tunnel-tokens", "notebooks=tok1").toString();
        assertEquals("--mode relay needs --tunnel-tokens, a file of the agents' backend=token entries",
                assertThrows(IllegalArgumentException.class, () -> parse("--mode", "relay")).getMessage());
        assertEquals("--tunnel-port needs --mode relay",
                assertThrows(IllegalArgumentException.class, () -> parse("--tunnel-port", "9443")).getMessage());
        assertEquals("--tunnel-tokens needs --mode relay", assertThrows(IllegalArgumentException.class,
                () -> parse("--tunnel-tokens", tokens, "--mode", "relay", "--mode", "regular")).getMessage(),
                "a later --mode regular turns the relay off, and its settings with it");
        assertEquals("--tunnel-allow-plaintext needs --mode relay or --mode agent:<uri>", assertThrows(
                IllegalArgumentException.class, () -> parse("--tunnel-allow-plaintext")).getMessage());
        assertEquals("--tunnel-backend is an agent's setting (--mode agent:<uri>), not a relay's",
                assertThrows(IllegalArgumentException.class, () -> parse("--mode", "relay", "--tunnel-tokens", tokens,
                        "--tunnel-backend", "notebooks")).getMessage());
        assertTrue(assertThrows(IllegalArgumentException.class, () -> parse("--mode", "relay", "--tunnel-tokens",
                tokens, "--tunnel-path", "/a/../b")).getMessage().startsWith("--tunnel-path: "));
        assertEquals("--tunnel-port: invalid tunnel port: 70000", assertThrows(IllegalArgumentException.class,
                () -> parse("--mode", "relay", "--tunnel-tokens", tokens, "--tunnel-port", "70000")).getMessage());
        assertEquals("--tunnel-port: not a number: x", assertThrows(IllegalArgumentException.class,
                () -> parse("--mode", "relay", "--tunnel-tokens", tokens, "--tunnel-port", "x")).getMessage());
        assertTrue(assertThrows(IllegalArgumentException.class, () -> parse("--mode", "relay", "--tunnel-tokens",
                dir.resolve("missing").toString())).getMessage().startsWith("--tunnel-tokens: cannot read "));
        String secret = "q3J5Vt0x9bKZr1mWl4p8sQ";
        String bad = file(dir, "bad-tokens", "Notebooks=" + secret).toString();
        String message = assertThrows(IllegalArgumentException.class,
                () -> parse("--mode", "relay", "--tunnel-tokens", bad)).getMessage();
        assertTrue(message.startsWith("--tunnel-tokens: "), message);
        assertFalse(message.contains(secret), "errors never quote a token: " + message);
        assertTrue(assertThrows(IllegalArgumentException.class, () -> parse("--mode", "relay", "--tunnel-tokens",
                tokens, "--tunnel-default-backend", "Notebooks")).getMessage().startsWith(
                        "--tunnel-default-backend: \"Notebooks\" is not a backend name"));
        String unsupported = assertThrows(IllegalArgumentException.class, () -> parse("--mode", "relays"))
                .getMessage();
        assertTrue(unsupported.endsWith("relay or agent:<uri>[,<uri>...])"), unsupported);
    }

    @Test
    void agentModeParsesIntoAgentOptions(@TempDir Path dir) throws IOException {
        Path token = file(dir, "token", "tok-1\nignored\n");
        HttpProxyServerBootstrap b = parse("--reverse", "https://a.test", "--mode", "agent:https://relay.example.com", "--tunnel-backend",
                "notebooks", "--tunnel-to", "http://localhost:8080", "--tunnel-connections", "3",
                "--tunnel-token-file", token.toString()).bootstrap();
        AgentOptions agent = BootstrapView.agent(b);
        assertNotNull(agent);
        assertNull(BootstrapView.relay(b));
        assertNull(BootstrapView.reverseProxy(b), "--mode replaces --reverse, as the other modes do");
        assertEquals(List.of(java.net.URI.create("https://relay.example.com")), agent.relays());
        assertEquals("notebooks", agent.backend());
        assertEquals(new ReverseProxyMode("http", "localhost", 8080), agent.target());
        assertEquals(3, agent.connections());
        assertEquals("tok-1", agent.token().get());
        Files.writeString(token, "tok-2\n");
        assertEquals("tok-2", agent.token().get(), "the file is read again for each tunnel");
        assertFalse(agent.allowPlaintextForTests());
        assertEquals("", console.toString(StandardCharsets.UTF_8), "a token file is no reason for a warning");

        AgentOptions several = BootstrapView.agent(parse("--mode",
                "agent:https://r1.example.com, https://r2.example.com:8443/tun/v1,", "--tunnel-backend", "notebooks")
                .bootstrap());
        assertEquals(List.of(java.net.URI.create("https://r1.example.com"),
                java.net.URI.create("https://r2.example.com:8443/tun/v1")), several.relays());
        assertEquals(2, several.connections(), "two tunnels by default");
        assertNull(several.token(), "no token unless one is given");
        assertNull(several.target(), "without --tunnel-to the target is --reverse's");

        AgentOptions plaintext = BootstrapView.agent(parse("--mode", "agent:http://127.0.0.1:9000", "--tunnel-backend",
                "b", "--tunnel-allow-plaintext").bootstrap());
        assertTrue(plaintext.allowPlaintextForTests());
        // The last --mode wins, as for the other modes.
        assertNull(BootstrapView.agent(parse("--mode", "agent:https://r.example", "--mode", "regular").bootstrap()));
        assertNotNull(BootstrapView.agent(parse("--mode", "regular", "--mode", "agent:https://r.example",
                "--tunnel-backend", "b").bootstrap()));
    }

    @Test
    void agentTcpPortsParseFromTheFlagAndTheProperty() throws IOException {
        AgentOptions agent = BootstrapView.agent(parse("--mode", "agent:https://relay.example.com", "--tunnel-backend",
                "db", "--tunnel-to", "http://localhost:8080", "--tunnel-tcp-ports", "5432, 22 6379,").bootstrap());
        assertEquals(List.of(22, 5432, 6379), List.copyOf(agent.tcpPorts()));
        assertNull(agent.tcpHost(), "the target's host");
        assertEquals(java.util.Set.of(), BootstrapView.agent(parse("--mode", "agent:https://relay.example.com",
                "--tunnel-backend", "db").bootstrap()).tcpPorts(), "none by default");
        java.util.Properties props = new java.util.Properties();
        props.setProperty("mode", "agent:https://relay.example.com");
        props.setProperty("tunnel_backend", "db");
        props.setProperty("tunnel_tcp_ports", "5432");
        assertEquals(java.util.Set.of(5432), BootstrapView.agent(BootstrapView.fromProperties(props)).tcpPorts());
        props.setProperty("tunnel_tcp_ports", "");
        assertEquals(java.util.Set.of(), BootstrapView.agent(BootstrapView.fromProperties(props)).tcpPorts());

        String relay = "agent:https://relay.example.com";
        assertEquals("--tunnel-tcp-ports: a TCP port must be 1 to 65535: 0", assertThrows(IllegalArgumentException.class,
                () -> parse("--mode", relay, "--tunnel-backend", "db", "--tunnel-tcp-ports", "22,0")).getMessage());
        assertEquals("--tunnel-tcp-ports: a TCP port must be 1 to 65535: 70000", assertThrows(
                IllegalArgumentException.class, () -> parse("--mode", relay, "--tunnel-backend", "db",
                        "--tunnel-tcp-ports", "70000")).getMessage());
        assertEquals("--tunnel-tcp-ports: not a number: ssh", assertThrows(IllegalArgumentException.class,
                () -> parse("--mode", relay, "--tunnel-backend", "db", "--tunnel-tcp-ports", "ssh")).getMessage());
        assertEquals("--tunnel-tcp-ports needs --mode agent:<uri>", assertThrows(IllegalArgumentException.class,
                () -> parse("--tunnel-tcp-ports", "22")).getMessage());
        java.nio.file.Path tokens = java.nio.file.Files.createTempFile("tokens", ".txt");
        try {
            java.nio.file.Files.writeString(tokens, "db=tok1\n");
            assertEquals("--tunnel-tcp-ports is an agent's setting (--mode agent:<uri>), not a relay's", assertThrows(
                    IllegalArgumentException.class, () -> parse("--mode", "relay", "--tunnel-tokens", tokens.toString(),
                            "--tunnel-tcp-ports", "22")).getMessage());
        } finally {
            java.nio.file.Files.delete(tokens);
        }
    }

    @Test
    void tunnelTokenOnTheCommandLineWarnsAndIsRedacted() throws IOException {
        String token = "s3cr3t-t0ken";
        HttpProxyServerBootstrap b = parse("--mode", "agent:https://relay.example.com", "--tunnel-backend", "notebooks",
                "--tunnel-to", "http://localhost:8080", "--tunnel-token", token).bootstrap();
        assertEquals(token, BootstrapView.agent(b).token().get());
        String out = console.toString(StandardCharsets.UTF_8);
        assertTrue(out.startsWith("Warning: --tunnel-token puts the agent's token on the command line"), out);
        assertTrue(out.contains("--tunnel-token-file") && out.contains("--tunnel-token-env"), out);
        assertFalse(out.contains(token), "the warning does not repeat the token");
        java.util.Map<String, Object> shown = BootstrapView.redactedCommandLine(b);
        assertEquals("[redacted]", shown.get("--tunnel-token"));
        assertFalse(shown.toString().contains(token), "/server_info: " + shown);
    }

    @Test
    void agentModeErrorsNameTheFlag(@TempDir Path dir) throws IOException {
        String relay = "agent:https://relay.example.com";
        String invalid = assertThrows(IllegalArgumentException.class,
                () -> parse("--mode", relay, "--tunnel-backend", "Note books")).getMessage();
        assertEquals("--tunnel-backend: \"Note books\" is not an agent's backend name (1 to 63 of a-z, 0-9 and"
                + " '-', starting with a letter or digit)", invalid);
        assertEquals("--mode agent:<uri> needs --tunnel-backend, the name of the backend the agent serves",
                assertThrows(IllegalArgumentException.class, () -> parse("--mode", relay)).getMessage());
        assertEquals("--tunnel-backend needs --mode agent:<uri>", assertThrows(IllegalArgumentException.class,
                () -> parse("--tunnel-backend", "notebooks")).getMessage());
        assertEquals("--tunnel-tokens is a relay's setting (--mode relay), not an agent's", assertThrows(
                IllegalArgumentException.class, () -> parse("--mode", relay, "--tunnel-backend", "b",
                        "--tunnel-tokens", "f")).getMessage());
        assertTrue(assertThrows(IllegalArgumentException.class, () -> parse("--mode", "agent:", "--tunnel-backend",
                "b")).getMessage().startsWith("--mode agent:<uri>[,<uri>...]: an agent needs at least one relay URI"));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> parse("--mode", "agent:ftp://r.example",
                "--tunnel-backend", "b")).getMessage().startsWith("--mode agent:<uri>[,<uri>...]: a relay is an https://"));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> parse("--mode", "agent:http://r.example",
                "--tunnel-backend", "b")).getMessage().startsWith("--mode agent:<uri>: the relay http://r.example is"
                        + " http://"), "plaintext relays need --tunnel-allow-plaintext");
        assertTrue(assertThrows(IllegalArgumentException.class, () -> parse("--mode", relay, "--tunnel-backend", "b",
                "--tunnel-to", "tcp://db:5432")).getMessage().startsWith("--tunnel-to: an agent's target is an"));
        assertEquals("--tunnel-connections: connections must be 1 to 64: 0", assertThrows(
                IllegalArgumentException.class, () -> parse("--mode", relay, "--tunnel-backend", "b",
                        "--tunnel-connections", "0")).getMessage());
        Path token = file(dir, "token", "tok");
        assertEquals("--tunnel-token, --tunnel-token-file: give the agent's token one way only", assertThrows(
                IllegalArgumentException.class, () -> parse("--mode", relay, "--tunnel-backend", "b", "--tunnel-token",
                        "t", "--tunnel-token-file", token.toString())).getMessage());
        String spaced = assertThrows(IllegalArgumentException.class, () -> parse("--mode", relay, "--tunnel-backend",
                "b", "--tunnel-token", "a\r\nX-Injected: 1")).getMessage();
        assertTrue(spaced.startsWith("--tunnel-token: the token is not a bearer token"), spaced);
        assertFalse(spaced.contains("Injected"), "errors never quote a token");
        assertTrue(assertThrows(IllegalArgumentException.class, () -> parse("--mode", relay, "--tunnel-backend", "b",
                "--tunnel-token-file", dir.resolve("missing").toString())).getMessage().startsWith(
                        "--tunnel-token-file: cannot read the tunnel token file "));
        Path empty = file(dir, "empty", "\n");
        assertTrue(assertThrows(IllegalArgumentException.class, () -> parse("--mode", relay, "--tunnel-backend", "b",
                "--tunnel-token-file", empty.toString())).getMessage().endsWith(" is empty"));
        String unset = "MICROPROXY_TEST_UNSET_" + Long.toHexString(System.nanoTime());
        assertEquals("--tunnel-token-env: the environment variable " + unset + " is not set", assertThrows(
                IllegalArgumentException.class, () -> parse("--mode", relay, "--tunnel-backend", "b",
                        "--tunnel-token-env", unset)).getMessage());
    }

    @Test
    void anAgentsBackendHasNoUnderscore(@TempDir Path dir) throws IOException {
        // MicroProxy-Backend, which carries it, takes no '_', so the agent would not start with one.
        String flag = assertThrows(IllegalArgumentException.class, () -> parse("--mode",
                "agent:https://relay.example.com", "--tunnel-backend", "note_books", "--tunnel-to",
                "http://127.0.0.1:8080")).getMessage();
        assertEquals("--tunnel-backend: \"note_books\" is not an agent's backend name (1 to 63 of a-z, 0-9 and '-',"
                + " starting with a letter or digit)", flag);
        Path config = file(dir, "agent.properties",
                "mode=agent:https://relay.example.com\ntunnel_backend=note_books\ntunnel_to=http://127.0.0.1:8080\n");
        String property = assertThrows(IllegalArgumentException.class, () -> parse("--config", config.toString()))
                .getMessage();
        assertTrue(property.startsWith("tunnel_backend: \"note_books\" is not an agent's backend name"), property);
        // A relay's backends follow its token file's rule, which allows '_'.
        Path tokens = file(dir, "tunnel-tokens", "note_books=tok1");
        assertEquals("note_books", BootstrapView.relay(parse("--mode", "relay", "--tunnel-tokens", tokens.toString(),
                "--tunnel-default-backend", "note_books").bootstrap()).defaultBackend());
    }

    @Test
    void anAgentTakesAnH2cTarget() throws IOException {
        AgentOptions agent = BootstrapView.agent(parse("--mode", "agent:https://relay.example.com", "--tunnel-backend",
                "grpc", "--tunnel-to", "h2c://127.0.0.1:50051").bootstrap());
        assertEquals(new ReverseProxyMode("h2c", "127.0.0.1", 50051), agent.target());
        // It speaks HTTP/2 only to that target, so HTTP/2 to servers cannot be off; the error says
        // it is the agent's target.
        HttpProxyServerBootstrap off = parse("--mode", "agent:https://relay.example.com", "--tunnel-backend", "grpc",
                "--tunnel-to", "h2c://127.0.0.1:50051", "--no-http2-upstream").bootstrap();
        String e = assertThrows(IllegalStateException.class, off::start).getMessage();
        assertTrue(e.startsWith("an agent's h2c:// target (AgentOptions.Builder.target, --tunnel-to, tunnel_to) is"
                + " spoken to in HTTP/2 only"), e);
    }

    @Test
    void agentTokenFromTheEnvironment() throws IOException {
        // An environment variable that is set to a bearer-token-shaped value (a path is one).
        String home = System.getenv("HOME");
        org.junit.jupiter.api.Assumptions.assumeTrue(home != null && home.strip().matches("[A-Za-z0-9\\-._~+/]+=*"),
                "HOME is not set to a bearer-token-shaped value");
        AgentOptions agent = BootstrapView.agent(parse("--mode", "agent:https://relay.example.com", "--tunnel-backend",
                "b", "--tunnel-token-env", "HOME").bootstrap());
        assertEquals(home.strip(), agent.token().get());
        assertEquals("", console.toString(StandardCharsets.UTF_8));
    }

    @Test
    void propertiesGiveTheSameTunnelOptionsAsTheFlags(@TempDir Path dir) throws IOException {
        Path tokens = file(dir, "tunnel-tokens", "notebooks=tok1");
        Path token = file(dir, "token", "tok1");
        java.util.Properties relayProps = new java.util.Properties();
        relayProps.setProperty("mode", "relay");
        relayProps.setProperty("tunnel_tokens", tokens.toString());
        relayProps.setProperty("tunnel_port", "9443");
        relayProps.setProperty("tunnel_path", "/tun");
        relayProps.setProperty("tunnel_default_backend", "notebooks");
        relayProps.setProperty("tunnel_allow_plaintext", "on");
        RelayOptions fromFile = BootstrapView.relay(BootstrapView.fromProperties(relayProps));
        RelayOptions fromFlags = BootstrapView.relay(parse("--mode", "relay", "--tunnel-tokens", tokens.toString(),
                "--tunnel-port", "9443", "--tunnel-path", "/tun", "--tunnel-default-backend", "notebooks",
                "--tunnel-allow-plaintext").bootstrap());
        assertEquals(fromFlags.toString(), fromFile.toString());
        assertEquals("notebooks", authenticate(fromFile, "notebooks", "tok1").backend());

        java.util.Properties agentProps = new java.util.Properties();
        agentProps.setProperty("mode", "agent:https://r1.example.com,https://r2.example.com");
        agentProps.setProperty("tunnel_backend", "notebooks");
        agentProps.setProperty("tunnel_to", "http://localhost:8080");
        agentProps.setProperty("tunnel_connections", "4");
        agentProps.setProperty("tunnel_token_file", token.toString());
        AgentOptions agentFromFile = BootstrapView.agent(BootstrapView.fromProperties(agentProps));
        AgentOptions agentFromFlags = BootstrapView.agent(parse("--mode",
                "agent:https://r1.example.com,https://r2.example.com", "--tunnel-backend", "notebooks", "--tunnel-to",
                "http://localhost:8080", "--tunnel-connections", "4", "--tunnel-token-file", token.toString())
                .bootstrap());
        assertEquals(agentFromFlags.toString(), agentFromFile.toString());
        assertEquals("tok1", agentFromFile.token().get());
        java.util.Properties literal = new java.util.Properties();
        literal.putAll(agentProps);
        literal.remove("tunnel_token_file");
        literal.setProperty("tunnel_token", "tok9");
        assertEquals("tok9", BootstrapView.agent(BootstrapView.fromProperties(literal)).token().get());

        // Errors name the keys.
        java.util.Properties stray = new java.util.Properties();
        stray.setProperty("tunnel_port", "9443");
        assertEquals("tunnel_port needs mode=relay", assertThrows(IllegalArgumentException.class,
                () -> BootstrapView.fromProperties(stray)).getMessage());
        java.util.Properties noBackend = new java.util.Properties();
        noBackend.setProperty("mode", "agent:https://r.example");
        assertEquals("mode=agent:<uri> needs tunnel_backend, the name of the backend the agent serves",
                assertThrows(IllegalArgumentException.class, () -> BootstrapView.fromProperties(noBackend)).getMessage());
        java.util.Properties badBackend = new java.util.Properties();
        badBackend.putAll(agentProps);
        badBackend.setProperty("tunnel_backend", "UPPER");
        assertTrue(assertThrows(IllegalArgumentException.class, () -> BootstrapView.fromProperties(badBackend))
                .getMessage().startsWith("tunnel_backend: \"UPPER\" is not an agent's backend name"));
    }

    @Test
    void tunnelFlagsChangeTheTunnelOfTheConfigFile(@TempDir Path dir) throws IOException {
        Path tokens = file(dir, "tunnel-tokens", "notebooks=tok1");
        Path relayConfig = file(dir, "relay.properties", "mode=relay\ntunnel_tokens=" + tokens.toString()
                .replace("\\", "\\\\") + "\ntunnel_path=/tun\n");
        RelayOptions relay = BootstrapView.relay(parse("--config", relayConfig.toString(), "--tunnel-port", "9443")
                .bootstrap());
        assertEquals(9443, relay.tunnelPort(), "the flag");
        assertEquals("/tun", relay.tunnelPath(), "the file's, kept");
        assertEquals("notebooks", authenticate(relay, "notebooks", "tok1").backend(), "the file's tokens, kept");
        assertNull(BootstrapView.relay(parse("--config", relayConfig.toString(), "--mode", "regular").bootstrap()));

        Path agentConfig = file(dir, "agent.properties", "mode=agent:https://r.example\ntunnel_backend=notebooks\n"
                + "tunnel_to=http://localhost:8080\n");
        AgentOptions agent = BootstrapView.agent(parse("--config", agentConfig.toString(), "--mode",
                "agent:https://other.example", "--tunnel-connections", "5").bootstrap());
        assertEquals(List.of(java.net.URI.create("https://other.example")), agent.relays());
        assertEquals("notebooks", agent.backend());
        assertEquals(5, agent.connections());
        assertEquals("--tunnel-tokens is a relay's setting (--mode relay), not an agent's", assertThrows(
                IllegalArgumentException.class, () -> parse("--config", agentConfig.toString(), "--tunnel-tokens",
                        tokens.toString())).getMessage());
        assertEquals("--mode relay needs --tunnel-tokens, a file of the agents' backend=token entries", assertThrows(
                IllegalArgumentException.class, () -> parse("--config", agentConfig.toString(), "--mode", "relay"))
                .getMessage(), "an agent from the file is no base for a relay");
    }

    @Test
    void aConfigFileAndTheFlagsTogetherGiveATunnelsRequiredSettings(@TempDir Path dir) throws IOException {
        Path tokens = file(dir, "tunnel-tokens", "notebooks=tok1");
        // The file's mode=relay, the flag's tokens.
        Path relayMode = file(dir, "relay-mode.properties", "mode=relay\ntunnel_path=/tun\n");
        RelayOptions relay = BootstrapView.relay(parse("--config", relayMode.toString(), "--tunnel-tokens",
                tokens.toString()).bootstrap());
        assertEquals("/tun", relay.tunnelPath(), "the file's");
        assertEquals("notebooks", authenticate(relay, "notebooks", "tok1").backend(), "the flag's tokens");
        // The file's tunnel_port, the flags' mode and tokens.
        Path relaySettings = file(dir, "relay-settings.properties", "tunnel_port=9443\n");
        assertEquals(9443, BootstrapView.relay(parse("--config", relaySettings.toString(), "--mode", "relay",
                "--tunnel-tokens", tokens.toString()).bootstrap()).tunnelPort());
        // The file's mode=agent:<uri> and target, the flag's backend.
        Path agentMode = file(dir, "agent-mode.properties", "mode=agent:https://r.example\n"
                + "tunnel_to=http://localhost:8080\n");
        AgentOptions agent = BootstrapView.agent(parse("--config", agentMode.toString(), "--tunnel-backend", "nb")
                .bootstrap());
        assertEquals(List.of(java.net.URI.create("https://r.example")), agent.relays());
        assertEquals("nb", agent.backend());
        assertEquals(ReverseProxyMode.parse("http://localhost:8080"), agent.target());

        // What neither gives is still missing; each setting is named as it was given.
        assertEquals("mode=relay needs tunnel_tokens, a file of the agents' backend=token entries", assertThrows(
                IllegalArgumentException.class, () -> parse("--config", relayMode.toString(), "--tunnel-port", "1"))
                .getMessage());
        assertEquals("tunnel_port needs mode=relay", assertThrows(IllegalArgumentException.class,
                () -> parse("--config", relaySettings.toString())).getMessage());
        assertEquals("tunnel_port needs mode=relay", assertThrows(IllegalArgumentException.class,
                () -> parse("--config", relaySettings.toString(), "--mode", "regular")).getMessage(),
                "a file's tunnel setting without its mode is an error of the file");
        assertEquals("mode=agent:<uri> needs tunnel_backend, the name of the backend the agent serves", assertThrows(
                IllegalArgumentException.class, () -> parse("--config", agentMode.toString(), "--tunnel-connections",
                        "3")).getMessage());
        assertEquals("--tunnel-backend is an agent's setting (--mode agent:<uri>), not a relay's", assertThrows(
                IllegalArgumentException.class, () -> parse("--config", relayMode.toString(), "--tunnel-tokens",
                        tokens.toString(), "--tunnel-backend", "nb")).getMessage());
        // Another --mode drops the file's tunnel with its mode.
        assertNull(BootstrapView.relay(parse("--config", relayMode.toString(), "--mode", "regular").bootstrap()));
        assertNull(BootstrapView.agent(parse("--config", agentMode.toString(), "--mode", "socks5").bootstrap()));
    }

    @Test
    void aTokenFlagReplacesTheTokenOfTheConfigFile(@TempDir Path dir) throws IOException {
        Path token = file(dir, "token", "tok-file");
        Path config = file(dir, "agent.properties", "mode=agent:https://r.example\ntunnel_backend=nb\n"
                + "tunnel_to=http://localhost:8080\ntunnel_token_file=" + token.toString().replace("\\", "\\\\") + "\n");
        assertEquals("tok-file", BootstrapView.agent(parse("--config", config.toString()).bootstrap()).token().get());
        assertEquals("tok-flag", BootstrapView.agent(parse("--config", config.toString(), "--tunnel-token",
                "tok-flag").bootstrap()).token().get(), "given another way, the flag's token, not two");
        assertTrue(console.toString(StandardCharsets.UTF_8).startsWith("Warning: --tunnel-token puts"));
        Path two = file(dir, "two.properties", "mode=agent:https://r.example\ntunnel_backend=nb\n"
                + "tunnel_token=a\ntunnel_token_env=HOME\n");
        assertEquals("tunnel_token, tunnel_token_env: give the agent's token one way only", assertThrows(
                IllegalArgumentException.class, () -> parse("--config", two.toString())).getMessage());
    }

    @Test
    void aTunnelTokenThatLooksLikeAnOptionIsRedactedToo() throws IOException {
        String token = "--Zk9aF0cE4pL2sR7tU";
        HttpProxyServerBootstrap b = parse("--mode", "agent:https://relay.example.com", "--tunnel-backend", "notebooks",
                "--tunnel-to", "http://localhost:8080", "--tunnel-token", token).bootstrap();
        assertEquals(token, BootstrapView.agent(b).token().get());
        java.util.Map<String, Object> shown = BootstrapView.redactedCommandLine(b);
        assertEquals("[redacted]", shown.get("--tunnel-token"));
        assertEquals("notebooks", shown.get("--tunnel-backend"), "the options after it are read as before");
        assertFalse(shown.toString().contains("Zk9aF0cE4pL2sR7tU"), "/server_info: " + shown);
    }
}

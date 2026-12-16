package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.time.Duration;
import java.util.Optional;
import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.BootstrapView;

/**
 * {@link ProtocolPolicy}: its presets, how its builders and layers combine, and how the
 * bootstrap, a properties file and the command line configure it.
 */
class ProtocolPolicyTest {

    private static ProtocolPolicy policy(HttpProxyServerBootstrap bootstrap, int version) {
        return BootstrapView.protocolPolicy(bootstrap, version);
    }

    private static HttpProxyServerBootstrap parse(String... args) throws IOException {
        return Launcher.parse(args, new PrintStream(OutputStream.nullOutputStream())).bootstrap();
    }

    @Test
    void thePresetsSetEveryField() {
        ProtocolPolicy defaults = ProtocolPolicy.defaults();
        assertEquals(Optional.of(false), defaults.resolveBeforeProxyToServerRequest());
        assertEquals(Optional.of(true), defaults.filterConnectAnswer());
        assertEquals(Optional.of(true), defaults.servePlainHttpAfterConnect());
        assertEquals(Optional.of(ProxyProtocolDestination.LOCAL_ADDRESS), defaults.proxyProtocolDestination());
        assertEquals(Optional.of(false), defaults.tlsRetryWithoutSni());
        assertEquals(Optional.of(Duration.ofSeconds(30)), defaults.requestHeadTimeout());
        assertEquals(Optional.empty(), defaults.allowChunkedLength(), "decided by withAllowChunkedLength");
        assertEquals(Optional.of(GeneratedResponses.REPLACEABLE), defaults.generatedResponses());
        assertEquals(Optional.of(MitmServerHandshake.DEFERRED), defaults.mitmServerHandshake());
        assertEquals(Optional.of(100), defaults.maxHeadersCount(), "Envoy's default, the one new protective limit");
        assertEquals(Optional.of(0), defaults.maxRequestsPerConnection());
        assertEquals(Optional.of(Duration.ZERO), defaults.maxConnectionDuration());
        assertEquals(Optional.of(Duration.ofSeconds(5)), defaults.drainTimeout());
        assertEquals(Optional.of(Duration.ZERO), defaults.requestTimeout());
        assertEquals(Optional.of(Duration.ZERO), defaults.maxStreamDuration());
        assertEquals(Optional.empty(), defaults.streamIdleTimeout(), "the connection's idle timeout");
        assertEquals(Optional.empty(), defaults.maxRequestHeadersKb(), "the protocols' own limits");
        assertEquals(Optional.of(HeadersWithUnderscoresAction.ALLOW), defaults.headersWithUnderscoresAction());

        ProtocolPolicy littleProxy = ProtocolPolicy.littleProxy();
        assertEquals(Optional.of(true), littleProxy.resolveBeforeProxyToServerRequest());
        assertEquals(Optional.of(false), littleProxy.filterConnectAnswer());
        assertEquals(Optional.of(false), littleProxy.servePlainHttpAfterConnect());
        assertEquals(Optional.of(ProxyProtocolDestination.SERVER_ADDRESS), littleProxy.proxyProtocolDestination());
        assertEquals(Optional.of(true), littleProxy.tlsRetryWithoutSni());
        assertEquals(Optional.of(Duration.ofSeconds(30)), littleProxy.requestHeadTimeout());
        assertEquals(Optional.empty(), littleProxy.allowChunkedLength());
        assertEquals(Optional.of(GeneratedResponses.REPLACEABLE), littleProxy.generatedResponses(), "as LittleProxy 2.x");
        assertEquals(Optional.of(MitmServerHandshake.EAGER), littleProxy.mitmServerHandshake());
        assertEquals(Optional.of(0), littleProxy.maxHeadersCount(), "Netty's decoder never counted fields");
        assertEquals(Optional.of(0), littleProxy.maxRequestsPerConnection());
        assertEquals(Optional.of(Duration.ZERO), littleProxy.maxConnectionDuration());
        assertEquals(Optional.of(Duration.ofSeconds(5)), littleProxy.drainTimeout());
        assertEquals(Optional.of(Duration.ZERO), littleProxy.requestTimeout());
        assertEquals(Optional.of(Duration.ZERO), littleProxy.maxStreamDuration());
        assertEquals(Optional.empty(), littleProxy.streamIdleTimeout());
        assertEquals(Optional.empty(), littleProxy.maxRequestHeadersKb());
        assertEquals(Optional.of(HeadersWithUnderscoresAction.ALLOW), littleProxy.headersWithUnderscoresAction());

        assertEquals(littleProxy, ProtocolPolicy.preset("LittleProxy"));
        assertEquals(defaults, ProtocolPolicy.preset("microproxy"));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.preset("netty"));
    }

    @Test
    void buildersSetFieldsOverAPresetAndLeaveTheRestUnset() {
        ProtocolPolicy p = ProtocolPolicy.builder().preset(ProtocolPolicy.littleProxy()).filterConnectAnswer(true).build();
        assertEquals(Optional.of(true), p.filterConnectAnswer());
        assertEquals(Optional.of(true), p.resolveBeforeProxyToServerRequest());

        ProtocolPolicy partial = ProtocolPolicy.builder().tlsRetryWithoutSni(true).build();
        assertEquals(Optional.empty(), partial.filterConnectAnswer());
        assertEquals("ProtocolPolicy[tls_retry_without_sni=true]", partial.toString());
        assertEquals(ProtocolPolicy.empty(), ProtocolPolicy.builder().build());

        ProtocolPolicy merged = partial.orElse(ProtocolPolicy.defaults());
        assertEquals(Optional.of(true), merged.tlsRetryWithoutSni());
        assertEquals(Optional.of(true), merged.filterConnectAnswer());
        assertNotEquals(ProtocolPolicy.defaults(), merged);

        // A preset applied after a field overwrites it.
        assertEquals(Optional.of(false), ProtocolPolicy.builder().filterConnectAnswer(true)
                .preset(ProtocolPolicy.littleProxy()).build().filterConnectAnswer());
    }

    @Test
    void fieldsAreSetByTheirConfigurationNames() {
        ProtocolPolicy p = ProtocolPolicy.builder().set("preset", "littleproxy")
                .set("filter-connect-answer", "TRUE").set("proxy_protocol_destination", "local_address").build();
        assertEquals(Optional.of(true), p.filterConnectAnswer());
        assertEquals(Optional.of(ProxyProtocolDestination.LOCAL_ADDRESS), p.proxyProtocolDestination());
        assertEquals(Optional.of(true), p.tlsRetryWithoutSni());
        assertEquals(Optional.of(GeneratedResponses.IN_PLACE),
                ProtocolPolicy.builder().set("generated_responses", "in-place").build().generatedResponses());
        assertEquals(Optional.of(MitmServerHandshake.EAGER),
                ProtocolPolicy.builder().set("mitm_server_handshake", "EAGER").build().mitmServerHandshake());
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().set("mitm_server_handshake", "now"));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().set("no_such_field", "true"));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().set("tls_retry_without_sni", "yes"));
        assertEquals(Optional.of(Duration.ofMillis(1234)), ProtocolPolicy.builder()
                .set("request_head_timeout", "1234").build().requestHeadTimeout());
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().set("request_head_timeout", "-1"));
        assertThrows(IllegalArgumentException.class,
                () -> ProtocolPolicy.builder().set("allow_chunked_length", "true"), "HTTP/1 only");
        assertEquals(Optional.of(true), new Http1PolicyBuilder().set("allow_chunked_length", "true").build()
                .allowChunkedLength());
        assertEquals(18, ProtocolPolicy.configurationNames().size());
    }

    @Test
    void theLimitsAreSetByTheirConfigurationNames() {
        ProtocolPolicy p = ProtocolPolicy.builder()
                .set("max_requests_per_connection", "7")
                .set("max-connection-duration", "60000")
                .set("drain_timeout", "250")
                .set("request_timeout", "1500")
                .set("stream_idle_timeout", "0")
                .set("max_stream_duration", "90000")
                .set("max_headers_count", "50")
                .set("max_request_headers_kb", "60")
                .set("headers_with_underscores_action", "DROP-HEADER")
                .build();
        assertEquals(Optional.of(7), p.maxRequestsPerConnection());
        assertEquals(Optional.of(Duration.ofMinutes(1)), p.maxConnectionDuration());
        assertEquals(Optional.of(Duration.ofMillis(250)), p.drainTimeout());
        assertEquals(Optional.of(Duration.ofMillis(1500)), p.requestTimeout());
        assertEquals(Optional.of(Duration.ZERO), p.streamIdleTimeout(), "zero: no limit, not the connection's");
        assertEquals(Optional.of(Duration.ofSeconds(90)), p.maxStreamDuration());
        assertEquals(Optional.of(50), p.maxHeadersCount());
        assertEquals(Optional.of(60), p.maxRequestHeadersKb());
        assertEquals(Optional.of(HeadersWithUnderscoresAction.DROP_HEADER), p.headersWithUnderscoresAction());
        assertEquals("ProtocolPolicy[max_requests_per_connection=7,max_connection_duration=60000,drain_timeout=250,"
                + "request_timeout=1500,stream_idle_timeout=0,max_stream_duration=90000,max_headers_count=50,"
                + "max_request_headers_kb=60,headers_with_underscores_action=drop_header]", p.toString());
        for (String name : java.util.List.of("max_requests_per_connection", "max_connection_duration", "drain_timeout",
                "request_timeout", "stream_idle_timeout", "max_stream_duration", "max_headers_count",
                "max_request_headers_kb", "headers_with_underscores_action")) {
            assertTrue(ProtocolPolicy.configurationNames().contains(name), name);
            assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().set(name, "-1"), name);
            assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().set(name, "lots"), name);
        }
        // The short and long names of each action, in any case.
        assertEquals(HeadersWithUnderscoresAction.ALLOW, HeadersWithUnderscoresAction.parse(" Allow "));
        assertEquals(HeadersWithUnderscoresAction.DROP_HEADER, HeadersWithUnderscoresAction.parse("drop"));
        assertEquals(HeadersWithUnderscoresAction.REJECT_REQUEST, HeadersWithUnderscoresAction.parse("reject"));
        assertEquals(HeadersWithUnderscoresAction.REJECT_REQUEST, HeadersWithUnderscoresAction.parse("reject_request"));
        assertThrows(IllegalArgumentException.class, () -> HeadersWithUnderscoresAction.parse("ignore"));
    }

    @Test
    void theLimitsTakeTheirEdgeValuesAndRefuseThoseBeyond() {
        // Zero is "no limit" for the counts and durations; the KiB limit is Envoy's 1 to 8192.
        assertEquals(Optional.of(0), ProtocolPolicy.builder().maxRequestsPerConnection(0).build().maxRequestsPerConnection());
        assertEquals(Optional.of(0), ProtocolPolicy.builder().maxHeadersCount(0).build().maxHeadersCount());
        assertEquals(Optional.of(Duration.ZERO), ProtocolPolicy.builder().drainTimeout(Duration.ZERO).build().drainTimeout());
        assertEquals(Optional.of(1), ProtocolPolicy.builder().maxRequestHeadersKb(1).build().maxRequestHeadersKb());
        assertEquals(Optional.of(8192), ProtocolPolicy.builder().set("max_request_headers_kb", "8192").build()
                .maxRequestHeadersKb());
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().maxRequestHeadersKb(0));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().set("max_request_headers_kb", "8193"));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().maxRequestsPerConnection(-1));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().maxHeadersCount(-1));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().maxConnectionDuration(Duration.ofMillis(-1)));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().drainTimeout(Duration.ofMillis(-1)));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().requestTimeout(Duration.ofMillis(-1)));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().streamIdleTimeout(Duration.ofMillis(-1)));
        assertThrows(IllegalArgumentException.class, () -> ProtocolPolicy.builder().maxStreamDuration(Duration.ofMillis(-1)));
        assertThrows(NullPointerException.class, () -> ProtocolPolicy.builder().requestTimeout(null));
        assertThrows(NullPointerException.class, () -> ProtocolPolicy.builder().headersWithUnderscoresAction(null));
    }

    @Test
    void theLimitsTakePartInEqualityAndMerging() {
        ProtocolPolicy a = ProtocolPolicy.builder().maxHeadersCount(50).streamIdleTimeout(Duration.ofSeconds(9)).build();
        ProtocolPolicy b = ProtocolPolicy.builder().maxHeadersCount(50).streamIdleTimeout(Duration.ofSeconds(9)).build();
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
        assertNotEquals(a, ProtocolPolicy.builder().maxHeadersCount(51).streamIdleTimeout(Duration.ofSeconds(9)).build());
        assertNotEquals(a, ProtocolPolicy.builder().maxHeadersCount(50).build());
        for (ProtocolPolicy other : java.util.List.of(
                ProtocolPolicy.builder().maxRequestsPerConnection(1).build(),
                ProtocolPolicy.builder().maxConnectionDuration(Duration.ofSeconds(1)).build(),
                ProtocolPolicy.builder().drainTimeout(Duration.ofSeconds(1)).build(),
                ProtocolPolicy.builder().requestTimeout(Duration.ofSeconds(1)).build(),
                ProtocolPolicy.builder().maxStreamDuration(Duration.ofSeconds(1)).build(),
                ProtocolPolicy.builder().maxRequestHeadersKb(1).build(),
                ProtocolPolicy.builder().headersWithUnderscoresAction(HeadersWithUnderscoresAction.REJECT_REQUEST).build())) {
            assertNotEquals(ProtocolPolicy.empty(), other, other.toString());
            // orElse and preset copy the field.
            assertEquals(other, ProtocolPolicy.empty().orElse(other));
            assertEquals(other, ProtocolPolicy.builder().preset(other).build());
            assertEquals(other, new Http1PolicyBuilder().preset(other).build());
        }
        ProtocolPolicy merged = a.orElse(ProtocolPolicy.defaults());
        assertEquals(Optional.of(50), merged.maxHeadersCount());
        assertEquals(Optional.of(Duration.ofSeconds(9)), merged.streamIdleTimeout());
        assertEquals(Optional.of(Duration.ofSeconds(5)), merged.drainTimeout());
        // The HTTP/1 builder returns itself for chaining.
        Http1PolicyBuilder h1 = new Http1PolicyBuilder().maxRequestsPerConnection(1).maxConnectionDuration(Duration.ZERO)
                .drainTimeout(Duration.ZERO).requestTimeout(Duration.ZERO).streamIdleTimeout(Duration.ZERO)
                .maxStreamDuration(Duration.ZERO).maxHeadersCount(1).maxRequestHeadersKb(1)
                .headersWithUnderscoresAction(HeadersWithUnderscoresAction.ALLOW).allowChunkedLength(true);
        assertEquals(Optional.of(1), h1.build().maxRequestsPerConnection());
    }

    @Test
    void bothPresetsResolveForTheServer() {
        // EffectivePolicy.of fails on any field the protocol's defaults leave unset that it requires.
        java.util.List<Object> microProxy = java.util.Arrays.asList(0, Duration.ZERO, Duration.ofSeconds(5), Duration.ZERO,
                null, Duration.ZERO, 100, 0, HeadersWithUnderscoresAction.ALLOW);
        java.util.List<Object> littleProxy = java.util.Arrays.asList(0, Duration.ZERO, Duration.ofSeconds(5), Duration.ZERO,
                null, Duration.ZERO, 0, 0, HeadersWithUnderscoresAction.ALLOW);
        HttpProxyServerBootstrap plain = TestBootstrap.bootstrap();
        HttpProxyServerBootstrap compat = TestBootstrap.bootstrap().withLittleProxyCompatibility();
        for (int version = 1; version <= 3; version++) {
            assertEquals(microProxy, BootstrapView.effectiveLimits(plain, version), "HTTP/" + version);
            assertEquals(version == 1 ? littleProxy : microProxy, BootstrapView.effectiveLimits(compat, version),
                    "HTTP/" + version + " with LittleProxy compatibility");
        }
        HttpProxyServerBootstrap allPresets = TestBootstrap.bootstrap().onHttp2(p -> p.preset(ProtocolPolicy.littleProxy()))
                .onHttp3(p -> p.preset(ProtocolPolicy.defaults()));
        assertEquals(littleProxy, BootstrapView.effectiveLimits(allPresets, 2));
        assertEquals(microProxy, BootstrapView.effectiveLimits(allPresets, 3));
    }

    @Test
    void theLimitsLayerAsTheOtherFields() {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withLittleProxyCompatibility()
                .withMaxRequestsPerConnection(10)
                .withMaxConnectionDuration(Duration.ofMinutes(2))
                .withDrainTimeout(Duration.ofSeconds(1))
                .withRequestTimeout(Duration.ofSeconds(20))
                .withStreamIdleTimeout(Duration.ofMinutes(5))
                .withMaxStreamDuration(Duration.ofMinutes(10))
                .withMaxHeadersCount(80)
                .withMaxRequestHeadersKb(60)
                .withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction.REJECT_REQUEST)
                .onHttp2(p -> p.maxHeadersCount(30).streamIdleTimeout(Duration.ofSeconds(30)))
                .onHttp1(p -> p.requestTimeout(Duration.ofSeconds(3)));
        // The bootstrap's setters are all protocols' layer, over every protocol's defaults
        // (LittleProxy's no-limit max_headers_count for HTTP/1 included).
        assertEquals(java.util.Arrays.asList(10, Duration.ofMinutes(2), Duration.ofSeconds(1), Duration.ofSeconds(3),
                Duration.ofMinutes(5), Duration.ofMinutes(10), 80, 60, HeadersWithUnderscoresAction.REJECT_REQUEST),
                BootstrapView.effectiveLimits(b, 1));
        // HTTP/2's own fields over all protocols'.
        assertEquals(java.util.Arrays.asList(10, Duration.ofMinutes(2), Duration.ofSeconds(1), Duration.ofSeconds(20),
                Duration.ofSeconds(30), Duration.ofMinutes(10), 30, 60, HeadersWithUnderscoresAction.REJECT_REQUEST),
                BootstrapView.effectiveLimits(b, 2));
        assertEquals(Optional.of(80), policy(b, 3).maxHeadersCount());
        assertEquals(Optional.of(Duration.ofMinutes(5)), policy(b, 3).streamIdleTimeout());
        // The policy of all protocols set after a protocol's own does not win over it.
        b.withMaxHeadersCount(90);
        assertEquals(Optional.of(30), policy(b, 2).maxHeadersCount());
        assertEquals(Optional.of(90), policy(b, 1).maxHeadersCount());

        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withMaxHeadersCount(-1));
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withMaxRequestHeadersKb(8193));
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withDrainTimeout(Duration.ofSeconds(-1)));
    }

    @Test
    void theUpstreamLimitsAreTheServers() {
        assertEquals(java.util.List.of(0, Duration.ZERO, Duration.ofSeconds(5)),
                BootstrapView.upstreamConnectionLimits(TestBootstrap.bootstrap()));
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withUpstreamMaxRequestsPerConnection(100)
                .withUpstreamMaxConnectionDuration(Duration.ofMinutes(1)).withUpstreamDrainTimeout(Duration.ZERO);
        assertEquals(java.util.List.of(100, Duration.ofMinutes(1), Duration.ZERO), BootstrapView.upstreamConnectionLimits(b));
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withUpstreamMaxRequestsPerConnection(-1));
        assertThrows(IllegalArgumentException.class,
                () -> TestBootstrap.bootstrap().withUpstreamMaxConnectionDuration(Duration.ofMillis(-1)));
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withUpstreamDrainTimeout(Duration.ofMillis(-1)));
    }

    @Test
    void compatibilityMakesLittleProxyHttp1sDefaultsOnly() {
        HttpProxyServerBootstrap compat = TestBootstrap.bootstrap().withLittleProxyCompatibility();
        assertEquals(ProtocolPolicy.littleProxy().orElse(policy(compat, 1)), policy(compat, 1));
        assertEquals(Optional.of(true), policy(compat, 1).resolveBeforeProxyToServerRequest());
        assertEquals(ProtocolPolicy.defaults(), policy(compat, 2));
        assertEquals(ProtocolPolicy.defaults(), policy(compat, 3));
        assertEquals(Optional.of(false), policy(TestBootstrap.bootstrap(), 1).resolveBeforeProxyToServerRequest());
        assertEquals(Optional.of(false), policy(compat, 1).allowChunkedLength());
    }

    @Test
    void explicitFieldsWinOverTheProtocolsDefaultsAndTheProtocolsOwnOverAllProtocols() {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withLittleProxyCompatibility()
                .withTlsRetryWithoutSni(false)
                .onAllProtocols(p -> p.filterConnectAnswer(true).servePlainHttpAfterConnect(false))
                .onHttp2(p -> p.servePlainHttpAfterConnect(true))
                .onHttp3(p -> p.preset(ProtocolPolicy.littleProxy()));
        // HTTP/1: LittleProxy's defaults, under every explicit field.
        assertEquals(Optional.of(false), policy(b, 1).tlsRetryWithoutSni());
        assertEquals(Optional.of(true), policy(b, 1).filterConnectAnswer());
        assertEquals(Optional.of(true), policy(b, 1).resolveBeforeProxyToServerRequest());
        // HTTP/2: MicroProxy's defaults, all protocols' fields, its own over them.
        assertEquals(Optional.of(false), policy(b, 2).resolveBeforeProxyToServerRequest());
        assertEquals(Optional.of(true), policy(b, 2).servePlainHttpAfterConnect());
        // HTTP/3: the preset set as its own policy wins over all protocols'.
        assertEquals(Optional.of(false), policy(b, 3).filterConnectAnswer());
        assertEquals(Optional.of(true), policy(b, 3).tlsRetryWithoutSni());

        // HTTP/1's own fields win over all protocols', in whatever order they were set.
        HttpProxyServerBootstrap order = TestBootstrap.bootstrap().onHttp1(p -> p.tlsRetryWithoutSni(true))
                .withTlsRetryWithoutSni(false);
        assertEquals(Optional.of(true), policy(order, 1).tlsRetryWithoutSni());
        assertEquals(Optional.of(false), policy(order, 2).tlsRetryWithoutSni());

        // HTTP/1's chunked-length field over the server's.
        HttpProxyServerBootstrap chunked = TestBootstrap.bootstrap().withAllowChunkedLength(true);
        assertEquals(Optional.of(true), policy(chunked, 1).allowChunkedLength());
        chunked.onHttp1(p -> p.allowChunkedLength(false));
        assertEquals(Optional.of(false), policy(chunked, 1).allowChunkedLength());
    }

    @Test
    void aClonedBootstrapKeepsItsPolicies() {
        HttpProxyServer server = TestBootstrap.bootstrap().withPort(0)
                .onHttp2(p -> p.tlsRetryWithoutSni(true)).onHttp1(p -> p.allowChunkedLength(true)).start();
        try {
            assertEquals(Optional.of(true), server.getProtocolPolicy(org.microproxy.http.HttpVersion.HTTP_2_0)
                    .tlsRetryWithoutSni());
            assertEquals(Optional.of(false), server.getProtocolPolicy(org.microproxy.http.HttpVersion.HTTP_1_1)
                    .tlsRetryWithoutSni());
            HttpProxyServerBootstrap clone = server.clone();
            assertEquals(Optional.of(true), policy(clone, 2).tlsRetryWithoutSni());
            assertEquals(Optional.of(true), policy(clone, 1).allowChunkedLength());
            // The clone's layers are its own.
            clone.onHttp2(p -> p.tlsRetryWithoutSni(false));
            assertEquals(Optional.of(true), server.getProtocolPolicy(org.microproxy.http.HttpVersion.HTTP_2_0)
                    .tlsRetryWithoutSni());
        } finally {
            server.abort();
        }
    }

    @Test
    void propertiesConfigureEachLayer() {
        Properties p = new Properties();
        p.setProperty("request_head_timeout", "1200");
        p.setProperty("policy.tls_retry_without_sni", "true");
        p.setProperty("policy.http1.preset", "littleproxy");
        p.setProperty("policy.http1.request_head_timeout", "250");
        p.setProperty("policy.http1.filter_connect_answer", "true");
        p.setProperty("policy.http1.allow_chunked_length", "true");
        p.setProperty("policy.http2.proxy_protocol_destination", "server_address");
        p.setProperty("policy.http3.serve_plain_http_after_connect", "false");
        HttpProxyServerBootstrap b = BootstrapView.fromProperties(p);
        assertEquals(Optional.of(true), policy(b, 1).resolveBeforeProxyToServerRequest());
        assertEquals(Optional.of(true), policy(b, 1).filterConnectAnswer(), "the layer's own fields over its preset");
        assertEquals(Optional.of(true), policy(b, 1).allowChunkedLength());
        assertEquals(Optional.of(ProxyProtocolDestination.SERVER_ADDRESS), policy(b, 2).proxyProtocolDestination());
        assertEquals(Optional.of(true), policy(b, 2).tlsRetryWithoutSni());
        assertEquals(Optional.of(false), policy(b, 3).servePlainHttpAfterConnect());
        assertEquals(Optional.of(Duration.ofMillis(250)), policy(b, 1).requestHeadTimeout());
        assertEquals(Optional.of(Duration.ofMillis(1200)), policy(b, 2).requestHeadTimeout());

        Properties compat = new Properties();
        compat.setProperty("littleproxy_compatibility", "true");
        assertEquals(Optional.of(false), policy(BootstrapView.fromProperties(compat), 1).filterConnectAnswer());
        assertEquals(Optional.of(true), policy(BootstrapView.fromProperties(compat), 2).filterConnectAnswer());

        Properties bad = new Properties();
        bad.setProperty("policy.http2.allow_chunked_length", "true");
        assertThrows(IllegalArgumentException.class, () -> BootstrapView.fromProperties(bad));
    }

    @Test
    void propertiesConfigureTheLimits() {
        Properties p = new Properties();
        p.setProperty("max_requests_per_connection", "10");
        p.setProperty("max_connection_duration", "120000");
        p.setProperty("drain_timeout", "1000");
        p.setProperty("request_timeout", "20000");
        p.setProperty("stream_idle_timeout", "300000");
        p.setProperty("max_stream_duration", "600000");
        p.setProperty("max_headers_count", "80");
        p.setProperty("max_request_headers_kb", "60");
        p.setProperty("headers_with_underscores_action", "drop_header");
        p.setProperty("policy.http2.max_headers_count", "30");
        p.setProperty("policy.http3.headers_with_underscores_action", "reject_request");
        p.setProperty("policy.http1.max_request_headers_kb", "8");
        p.setProperty("upstream_max_requests_per_connection", "1000");
        p.setProperty("upstream_max_connection_duration", "60000");
        p.setProperty("upstream_drain_timeout", "2000");
        HttpProxyServerBootstrap b = BootstrapView.fromProperties(p);
        assertEquals(java.util.Arrays.asList(10, Duration.ofMinutes(2), Duration.ofSeconds(1), Duration.ofSeconds(20),
                Duration.ofMinutes(5), Duration.ofMinutes(10), 80, 8, HeadersWithUnderscoresAction.DROP_HEADER),
                BootstrapView.effectiveLimits(b, 1));
        assertEquals(Optional.of(30), policy(b, 2).maxHeadersCount());
        assertEquals(Optional.of(60), policy(b, 2).maxRequestHeadersKb());
        assertEquals(Optional.of(HeadersWithUnderscoresAction.REJECT_REQUEST), policy(b, 3).headersWithUnderscoresAction());
        assertEquals(Optional.of(80), policy(b, 3).maxHeadersCount());
        assertEquals(java.util.List.of(1000, Duration.ofMinutes(1), Duration.ofSeconds(2)),
                BootstrapView.upstreamConnectionLimits(b));

        for (String[] bad : new String[][] {{"max_headers_count", "-1"}, {"request_timeout", "soon"},
                {"headers_with_underscores_action", "ignore"}, {"policy.http2.max_request_headers_kb", "0"},
                {"upstream_drain_timeout", "-5"}}) {
            Properties props = new Properties();
            props.setProperty(bad[0], bad[1]);
            assertThrows(IllegalArgumentException.class, () -> BootstrapView.fromProperties(props), bad[0]);
        }
    }

    @Test
    void theCommandLineConfiguresEachLayer() throws IOException {
        HttpProxyServerBootstrap b = parse("--request-head-timeout", "1000", "--policy", "tls_retry_without_sni=true",
                "--http1-policy", "preset=littleproxy,filter_connect_answer=true,allow_chunked_length=true,request_head_timeout=250",
                "--http2-policy", "proxy_protocol_destination=server_address",
                "--http3-policy", "serve-plain-http-after-connect=false");
        assertEquals(Optional.of(true), policy(b, 1).resolveBeforeProxyToServerRequest());
        assertEquals(Optional.of(true), policy(b, 1).filterConnectAnswer());
        assertEquals(Optional.of(true), policy(b, 1).allowChunkedLength());
        assertEquals(Optional.of(ProxyProtocolDestination.SERVER_ADDRESS), policy(b, 2).proxyProtocolDestination());
        assertEquals(Optional.of(true), policy(b, 3).tlsRetryWithoutSni());
        assertEquals(Optional.of(false), policy(b, 3).servePlainHttpAfterConnect());
        assertEquals(Optional.of(Duration.ofMillis(250)), policy(b, 1).requestHeadTimeout());
        assertEquals(Optional.of(Duration.ofMillis(1000)), policy(b, 2).requestHeadTimeout());

        HttpProxyServerBootstrap compat = parse("--littleproxy-compat");
        assertEquals(Optional.of(false), policy(compat, 1).filterConnectAnswer());
        assertEquals(Optional.of(true), policy(compat, 2).filterConnectAnswer());

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> parse("--http2-policy", "allow_chunked_length=true"));
        assertTrue(e.getMessage().contains("--http2-policy"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> parse("--policy", "preset"));
    }
}

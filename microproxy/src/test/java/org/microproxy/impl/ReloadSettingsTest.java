package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.DestinationPolicy;
import org.microproxy.FlowContext;
import org.microproxy.HostResolver;
import org.microproxy.Http2Options;
import org.microproxy.Http3Options;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersAdapter;
import org.microproxy.HttpFiltersSourceAdapter;
import org.microproxy.HttpProxyServer;
import org.microproxy.JwtProvider;
import org.microproxy.NoProxyRules;
import org.microproxy.ReverseRoutes;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.UpstreamCluster;
import org.microproxy.UpstreamProxyManager;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;

/** What a reload does to what the proxy works out of its settings: its warnings, whom it counts as many clients, what it charges. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadSettingsTest {

    private HttpProxyServer proxy;
    private final List<String> logged = new CopyOnWriteArrayList<>();
    private final Logger logger = Logger.getLogger("org.microproxy.impl.SecurityWarnings");
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            logged.add(record.getMessage());
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };

    @AfterEach
    void tearDown() {
        logger.removeHandler(handler);
        if (proxy != null) proxy.abort();
    }

    /** One that nobody decided about would be taken without effect. */
    @Test
    void everySettingIsLiveOrNeedsARestart() {
        TreeSet<String> fields = new TreeSet<>();
        Stream.of(DefaultHttpProxyServerBootstrap.class.getDeclaredFields())
                .filter(f -> !Modifier.isStatic(f.getModifiers()) && !f.isSynthetic()).forEach(f -> fields.add(f.getName()));
        assertTrue(fields.remove("securityWarningsTold"), "what was logged is no setting");
        assertEquals(fields, new TreeSet<>(LiveFields.names()));
        assertEquals(fields.size(), LiveFields.names().size(), "one is there twice");
    }

    /** A reload takes only what differs: a part of these that their {@code equals} does not know would change without effect. */
    @Test
    void everyPartOfRoutesAndProxiesCounts() {
        assertEquals("autoHostRewrite clusters directResponse hashPolicies headers host hostRewriteLiteral jwt jwtClientChooses maxStreamDuration path"
                + " pathPrefix pathRegex pathRewrite redirect requestHeadersToAdd requestHeadersToRemove responseHeadersToAdd"
                + " responseHeadersToRemove retryPolicy scheme", fields(ReverseRoutes.Route.class));
        // (Told apart by what they are, not by how they read: one audience with a comma in it is not two.)
        assertNotEquals(provider("a,b"), provider("a", "b"));
        assertEquals(provider("a", "b"), provider("a", "b"));
        assertEquals(provider("a", "b").hashCode(), provider("a", "b").hashCode());
        assertEquals("algorithms audiences cacheDuration claimToHeaders clockSkew forward forwardPayloadHeader issuer localJwks locations"
                + " maxStale name remoteJwks remoteJwksCaFile requireExpiration", fields(JwtProvider.class));
        List<UpstreamCluster> api = List.of(UpstreamCluster.parse("api=http://a.test:80"));
        ReverseRoutes asks = ReverseRoutes.of(List.of(ReverseRoutes.Route.parse("any -> api jwt:id", api)));
        assertEquals(asks, ReverseRoutes.of(List.of(ReverseRoutes.Route.parse("any -> api jwt:id", api))));
        for (String other : List.of("any -> api jwt:none", "any -> api jwt:two", "any -> api jwt:id,allow_missing", "any -> api jwt:id jwt_client_chooses:true")) {
            assertNotEquals(asks, ReverseRoutes.of(List.of(ReverseRoutes.Route.parse(other, api))), other);
        }
        assertEquals("host path pathRewrite port responseCode scheme stripQuery", fields(ReverseRoutes.Redirect.class));
        assertEquals("prefix regex substitution", fields(ReverseRoutes.PathRewrite.class));
        assertEquals("clusters routes", fields(ReverseRoutes.class));
        assertEquals("fallbackToDirect httpProxies httpsProxies noProxy", fields(UpstreamProxyManager.class));
        assertEquals("rules", fields(NoProxyRules.class));
    }

    private static JwtProvider provider(String... audiences) {
        return JwtProvider.builder("id").issuer("https://id.test").audiences(audiences).localJwks(java.nio.file.Path.of("/keys")).build();
    }

    private static String fields(Class<?> type) {
        return String.join(" ", Stream.of(type.getDeclaredFields()).filter(f -> !Modifier.isStatic(f.getModifiers()) && !f.isSynthetic())
                .map(java.lang.reflect.Field::getName).sorted().toList());
    }

    /** Each protection that a reload takes away is named and logged, also one that was logged at the start and is back since. */
    @Test
    void whatIsWeakerIsSaidEachTime() {
        proxy = TestBootstrap.bootstrap().withPort(0).withAllowTrace(true).start();
        logger.addHandler(handler);
        assertEquals(List.of(), proxy.reload(b -> b.withConnectTimeout(1000)).weaker(), "it was so before");
        assertEquals(List.of(), proxy.reload(b -> b.withAllowTrace(false)).weaker());
        assertEquals(List.of(), logged);
        for (int i = 0; i < 2; i++) {
            List<String> weaker = proxy.reload(b -> b.withAllowTrace(true).withIdleConnectionTimeout(Duration.ZERO)).weaker();
            assertEquals(List.of("allow_trace", "idle_connection_timeout"), weaker.stream().map(w -> w.split(":")[0]).sorted().toList());
            assertEquals(2, logged.size(), logged.toString());
            assertTrue(logged.stream().anyMatch(l -> l.contains("setting=allow_trace allows: ")), logged.toString());
            assertTrue(settingsWarnedOf().containsAll(List.of("allow_trace", "idle_connection_timeout")));
            logged.clear();
            proxy.reload(b -> b.withAllowTrace(false).withIdleConnectionTimeout(Duration.ofSeconds(70)));
            assertFalse(settingsWarnedOf().contains("allow_trace"));
        }
        assertEquals(List.of(), logged);
    }

    private List<String> settingsWarnedOf() {
        return SecurityWarnings.list((DefaultHttpProxyServer) proxy).stream().map(SecurityWarnings.Warning::setting).toList();
    }

    /** What a cache is told of a request goes by the settings the request does: whether others use the proxy, and whether its URL is all. */
    @Test
    void aCacheIsToldOfTheUsersAndRoutesThereAre() throws Exception {
        List<Boolean> told = new CopyOnWriteArrayList<>();
        com.sun.net.httpserver.HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "ok"));
        try {
            String to = "web=http://127.0.0.1:" + origin.getAddress().getPort();
            proxy = TestBootstrap.bootstrap().withPort(0)
                    .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse(to))))
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(HttpRequest arrived, FlowContext ctx) {
                            return new HttpFiltersAdapter(arrived, ctx) {
                                @Override
                                public HttpResponse clientToProxyRequest(HttpObject object) {
                                    if (object instanceof HttpRequest r) {
                                        told.add(ctx.mayHaveOtherUsers());
                                        told.add(ctx.sharedCacheUrl(r).isPresent());
                                    }
                                    return null;
                                }
                            };
                        }
                    }).start();
            get("");
            assertEquals(List.of(false, true), told);
            told.clear();
            proxy.reload(b -> b.withReverseRoutes(ReverseRoutes.of(
                    ReverseRoutes.route().header("x-group", "a").to(UpstreamCluster.parse(to)),
                    ReverseRoutes.route().to(UpstreamCluster.parse(to)))));
            get("");
            assertEquals(List.of(false, false), told);
            told.clear();
            proxy.reload(b -> b.withProxyAuthenticator(BasicCredentials.builder().add("alice", "a").add("bob", "b").build()));
            get("Proxy-Authorization: Basic YWxpY2U6YQ==\r\n");
            assertEquals(List.of(true, false), told);
        } finally {
            origin.stop(0);
        }
    }

    private void get(String header) throws Exception {
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET / HTTP/1.1\r\nHost: client.test\r\n" + header + "Connection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
    }

    /** Nobody asks the DNS for a name that is denied: who runs its zone would learn what a client put into the name. */
    @Test
    void aNameThatIsDeniedByNowIsNotLookedUp() throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withDestinationPolicy(DestinationPolicy.permitAll()).withServerResolver((host, port) -> {
            asked.add(host);
            return new InetSocketAddress(InetAddress.getLoopbackAddress(), port);
        }).start();
        HostResolver resolver = ((DefaultHttpProxyServer) proxy).serverResolver;
        resolver.resolve("secret.leak.test", 443);
        resolver.resolveAll("secret.leak.test", 443);
        assertEquals(List.of("secret.leak.test", "secret.leak.test"), asked);
        asked.clear();
        proxy.reload(b -> b.withDestinationPolicy(DestinationPolicy.permitAll().toBuilder().denyHost("*.leak.test").build()));
        assertThrows(IOException.class, () -> resolver.resolve("secret.leak.test", 443));
        assertThrows(IOException.class, () -> resolver.resolveAll("secret.leak.test", 443));
        assertEquals(List.of(), asked);
    }

    /** A load balancer that a reload names has many clients behind it, and one it names no more is a client like others. */
    @Test
    void whoStandsForManyClientsFollows() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withTrustedProxies("10.0.0.1").start();
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        InetAddress one = InetAddress.getByName("10.0.0.1");
        InetAddress other = InetAddress.getByName("10.0.0.2");
        assertEquals(List.of(true, false), List.of(server.crowd(one), server.crowd(other)));
        proxy.reload(b -> b.withTrustedProxies("10.0.0.2"));
        assertEquals(List.of(false, true), List.of(server.crowd(one), server.crowd(other)));
    }

    /** A connection's place covers a head as large as was allowed at the start: with more allowed since, more is charged as it comes. */
    @Test
    void aLargerHeadThanAtTheStartIsCharged() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMaxHeaderSize(2048).withMaxInitialLineLength(1024)
                .withHttp2Options(Http2Options.builder().maxHeaderListSize(2048).build())
                .withHttp3Options(Http3Options.builder().maxFieldSectionSize(2048).build()).start();
        proxy.reload(b -> b.withMaxHeaderSize(24 * 1024));
        try (Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            TestSupport.eventually("the connection's place", () -> ConnectionLimitsProbe.bytes(proxy) > 0);
            long place = ConnectionLimitsProbe.bytes(proxy);
            TestSupport.write(s.getOutputStream(), "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nX: "
                    + "x".repeat(20 * 1024));
            // (It is there up to three times.)
            TestSupport.eventually("charged", () -> ConnectionLimitsProbe.bytes(proxy) >= place + 3 * 17 * 1024);
        }
    }

    /** A clone, or another reload, may take a copy of what was logged while a reload goes on to log. */
    @Test
    void whatWasLoggedCanBeReadWhileMoreIs() {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) org.microproxy.TestBootstrap.bootstrap().withPort(0)
                .withDestinationPolicy(org.microproxy.DestinationPolicy.denyInternal())
                .withIdleConnectionTimeout(java.time.Duration.ofSeconds(70)).withAllowChunkedLength(true).start();
        java.util.List<String> there = new java.util.ArrayList<>();
        java.util.concurrent.atomic.AtomicReference<java.util.Iterator<String>> copying = new java.util.concurrent.atomic.AtomicReference<>();
        java.util.List<String> copied = new java.util.ArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (copying.get() != null) return;
                // (One was logged at the start, and now the first of two: a copy begins here, as copy() makes it, and goes on later.)
                there.addAll(server.live().config.securityWarningsTold);
                copying.set(server.live().config.securityWarningsTold.iterator());
                copied.add(copying.get().next());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger(SecurityWarnings.class.getName());
        logger.addHandler(handler);
        try {
            server.reload(b -> b.withDestinationPolicy(org.microproxy.DestinationPolicy.builder().permitAll(true).build())
                    .withIdleConnectionTimeout(java.time.Duration.ZERO));
            copying.get().forEachRemaining(copied::add);
            // (Or more: under a memory limit the start has one about sockets.)
            assertTrue(there.size() >= 2, there.toString());
            assertTrue(copied.containsAll(there), copied.toString());
            // Both are known to a clone: it logs neither again.
            assertTrue(((DefaultHttpProxyServerBootstrap) server.clone()).securityWarningsTold
                    .containsAll(java.util.List.of("allow_all_destinations", "idle_connection_timeout")));
        } finally {
            logger.removeHandler(handler);
            server.abort();
        }
    }
}

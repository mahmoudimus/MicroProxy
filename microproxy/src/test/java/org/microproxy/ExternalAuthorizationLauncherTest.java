package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.extras.ConcurrencyLimiter;
import org.microproxy.extras.ExternalAuthorization;

/** The external authorization filter's flags and properties keys. */
class ExternalAuthorizationLauncherTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private Launcher.Parsed parse(String... args) throws IOException {
        Launcher.Parsed parsed = Launcher.parse(args, new PrintStream(new ByteArrayOutputStream(), true,
                StandardCharsets.UTF_8));
        closeables.addAll(parsed.resources());
        return parsed;
    }

    private static ExternalAuthorization authz(Launcher.Parsed parsed) {
        ExternalAuthorization authz = ExternalAuthorization.find(parsed.bootstrap().getFiltersSource());
        assertNotNull(authz, "an ExternalAuthorization among the filters");
        return authz;
    }

    @Test
    void everyFlagReachesTheFilter() throws IOException {
        Launcher.Parsed parsed = parse("--port", "0", "--ext-authz", "http://authz:9000/check",
                "--ext-authz-timeout", "750", "--ext-authz-failure-mode-allow",
                "--ext-authz-allowed-headers", "Authorization,cookie",
                "--ext-authz-allowed-upstream-headers", "x-user, x-tenant",
                "--ext-authz-cache-key-headers", "authorization",
                "--ext-authz-cache-ttl", "30000", "--ext-authz-cache-max-entries", "50");
        ExternalAuthorization authz = authz(parsed);
        assertEquals(URI.create("http://authz:9000/check"), authz.service());
        assertEquals(Duration.ofMillis(750), authz.timeout());
        assertTrue(authz.failureModeAllow());
        assertEquals(List.of("authorization", "cookie"), authz.allowedRequestHeaders());
        assertEquals(List.of("x-user", "x-tenant"), authz.allowedUpstreamHeaders());
        assertEquals(List.of("authorization"), authz.cacheKeyHeaders());
        assertEquals(Duration.ofSeconds(30), authz.cacheTtl());
        assertEquals(50, authz.cacheMaxEntries());
        assertTrue(parsed.resources().contains(authz), "closed with the proxy");
    }

    @Test
    void theDefaultsAreEnvoysAndNoFlagMeansNoFilter() throws IOException {
        ExternalAuthorization authz = authz(parse("--port", "0", "--ext-authz", "https://authz.internal"));
        assertEquals(Duration.ofMillis(200), authz.timeout());
        assertFalse(authz.failureModeAllow());
        assertEquals(List.of(), authz.allowedRequestHeaders());
        assertEquals(Duration.ZERO, authz.cacheTtl());
        assertNull(ExternalAuthorization.find(parse("--port", "0").bootstrap().getFiltersSource()));
    }

    @Test
    void aGrpcServiceIsGivenByItsScheme() throws IOException {
        assertEquals(URI.create("grpcs://authz:9191"), authz(parse("--port", "0", "--ext-authz", "grpcs://authz:9191")).service());
        assertThrows(IllegalArgumentException.class, () -> parse("--ext-authz", "grpc://authz/check"));
    }

    @Test
    void badFlagsAreRefused() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> parse("--ext-authz-timeout", "500"));
        assertEquals("--ext-authz-* options need --ext-authz <url>", e.getMessage());
        e = assertThrows(IllegalArgumentException.class,
                () -> parse("--ext-authz", "http://a", "--ext-authz-timeout", "0"));
        assertTrue(e.getMessage().startsWith("--ext-authz: ext_authz_timeout=0"), e.getMessage());
        e = assertThrows(IllegalArgumentException.class, () -> parse("--ext-authz", "ftp://a"));
        assertTrue(e.getMessage().startsWith("--ext-authz: ext_authz=ftp://a"), e.getMessage());
        e = assertThrows(IllegalArgumentException.class,
                () -> parse("--ext-authz", "http://a", "--ext-authz-cache-key-headers", "authorization"));
        assertTrue(e.getMessage().contains("cache TTL"), e.getMessage());
        e = assertThrows(IllegalArgumentException.class,
                () -> parse("--ext-authz", "http://a", "--ext-authz-allowed-headers", "host"));
        assertTrue(e.getMessage().contains("host"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> parse("--ext-authz"));
    }

    @Test
    void theFilterGoesAfterTheConcurrencyLimiterAndBeforeTheOthers() throws IOException {
        Launcher.Parsed parsed = parse("--port", "0", "--anticache", "--max-concurrent-per-client", "4",
                "--ext-authz", "http://authz");
        HttpFiltersChain chain = assertInstanceOf(HttpFiltersChain.class, parsed.bootstrap().getFiltersSource());
        assertInstanceOf(ConcurrencyLimiter.class, chain.sources().get(0));
        assertInstanceOf(ExternalAuthorization.class, chain.sources().get(1));
        assertEquals(3, chain.sources().size(), chain.sources().toString());
    }

    @Test
    void propertiesKeysConfigureItAndFlagsChangeIt(@TempDir Path dir) throws IOException {
        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, """
                max_concurrent_per_client=2
                ext_authz=http://authz:9000/v1
                ext_authz_timeout=900
                ext_authz_failure_mode_allow=true
                ext_authz_allowed_headers=authorization
                ext_authz_allowed_upstream_headers=x-user
                ext_authz_cache_key_headers=authorization
                ext_authz_cache_ttl=5000
                ext_authz_cache_max_entries=7
                """);
        ExternalAuthorization fromFile = authz(parse("--config", config.toString()));
        assertEquals(URI.create("http://authz:9000/v1"), fromFile.service());
        assertEquals(Duration.ofMillis(900), fromFile.timeout());
        assertTrue(fromFile.failureModeAllow());
        assertEquals(List.of("authorization"), fromFile.allowedRequestHeaders());
        assertEquals(List.of("x-user"), fromFile.allowedUpstreamHeaders());
        assertEquals(Duration.ofSeconds(5), fromFile.cacheTtl());
        assertEquals(7, fromFile.cacheMaxEntries());
        HttpFiltersChain chain = assertInstanceOf(HttpFiltersChain.class,
                TestBootstrap.bootstrapFromFile(config).getFiltersSource());
        assertInstanceOf(ConcurrencyLimiter.class, chain.sources().get(0), "the limiter stays first");
        assertInstanceOf(ExternalAuthorization.class, chain.sources().get(1));

        Launcher.Parsed changed = parse("--config", config.toString(), "--ext-authz-timeout", "100");
        ExternalAuthorization authz = authz(changed);
        assertEquals(Duration.ofMillis(100), authz.timeout(), "the flag wins");
        assertEquals(URI.create("http://authz:9000/v1"), authz.service(), "the rest from the file");
        assertEquals(List.of("x-user"), authz.allowedUpstreamHeaders());
        long count = ((HttpFiltersChain) changed.bootstrap().getFiltersSource()).sources().stream()
                .filter(s -> s instanceof ExternalAuthorization).count();
        assertEquals(1, count, "replaced, not added");
    }

    @Test
    void aPropertiesKeyWithoutTheServiceIsRefused(@TempDir Path dir) throws IOException {
        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, "ext_authz_timeout=100\n");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> TestBootstrap.bootstrapFromFile(config));
        assertEquals("ext_authz_timeout needs ext_authz", e.getMessage());
        Files.writeString(config, "ext_authz=http://a\next_authz_failure_mode_allow=perhaps\n");
        e = assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrapFromFile(config));
        assertTrue(e.getMessage().startsWith("ext_authz_failure_mode_allow=perhaps"), e.getMessage());
    }

    @Test
    void aProxyFromTheCommandLineAsksTheService() throws IOException {
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closeables.add(() -> origin.stop(0));
        HttpServer service = TestSupport.origin(exchange -> {
            boolean ok = "Bearer yes".equals(exchange.getRequestHeaders().getFirst("Authorization"));
            if (ok) exchange.getResponseHeaders().add("X-User", "alice");
            TestSupport.fixed(ok ? 200 : 401, ok ? "" : "who?").handle(exchange);
        });
        closeables.add(() -> service.stop(0));
        HttpProxyServer proxy = Launcher.start(new String[] {"--port", "0", "--allow-all-destinations", "--connect-any-port", "--connect-ip-literals", "--ext-authz",
                TestSupport.url(service, "/"), "--ext-authz-timeout", "5000",
                "--ext-authz-allowed-headers", "authorization", "--ext-authz-allowed-upstream-headers", "x-user"},
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
        closeables.add(proxy::abort);
        var client = TestSupport.client(proxy);
        var refused = TestSupport.get(client, TestSupport.url(origin, "/x"));
        assertEquals(401, refused.statusCode());
        assertEquals("who?", refused.body());
        var allowed = TestSupport.send(client, java.net.http.HttpRequest.newBuilder(URI.create(
                TestSupport.url(origin, "/x"))).header("Authorization", "Bearer yes").build());
        assertEquals(200, allowed.statusCode());
        assertEquals(List.of("alice"), TestSupport.echoedHeader(allowed.body(), "x-user"));
    }
}

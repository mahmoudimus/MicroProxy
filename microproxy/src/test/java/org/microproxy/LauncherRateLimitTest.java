package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.extras.ConcurrencyLimiter;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.extras.MapLocal;

/** {@code --local-rate-limit}, {@code --local-rate-limit-shadow} and their properties. */
class LauncherRateLimitTest {

    private final ByteArrayOutputStream console = new ByteArrayOutputStream();

    private HttpProxyServerBootstrap parse(String... args) throws IOException {
        return Launcher.parse(args, new PrintStream(console, true, StandardCharsets.UTF_8)).bootstrap();
    }

    private static List<HttpFiltersSource> filters(HttpProxyServerBootstrap bootstrap) {
        HttpFiltersSource source = bootstrap.getFiltersSource();
        return source instanceof HttpFiltersChain chain ? chain.sources() : List.of(source);
    }

    @Test
    void theFlagsAreInTheHelp() throws IOException {
        assertNull(Launcher.parse(new String[] {"--help"}, new PrintStream(console, true, StandardCharsets.UTF_8)));
        String usage = console.toString(StandardCharsets.UTF_8);
        assertTrue(usage.contains("--local-rate-limit <spec> "), usage);
        assertTrue(usage.contains("--local-rate-limit-shadow "), usage);
    }

    @Test
    void theFlagInstallsALimiterAfterTheOtherFilters() throws IOException {
        HttpProxyServerBootstrap bootstrap = parse("--max-concurrent-per-client", "4", "--block-list", "|~d example.com|403",
                "--local-rate-limit", "10/500ms,key=header:x-rl-key,burst=20,headers");
        List<HttpFiltersSource> filters = filters(bootstrap);
        assertInstanceOf(ConcurrencyLimiter.class, filters.getFirst());
        LocalRateLimiter limiter = assertInstanceOf(LocalRateLimiter.class, filters.getLast(), filters.toString());
        assertEquals(20, limiter.maxTokens());
        assertEquals(10, limiter.tokensPerFill());
        assertEquals(Duration.ofMillis(500), limiter.fillInterval());
        assertTrue(limiter.responseHeaders());
        assertFalse(limiter.shadow());

        assertTrue(assertInstanceOf(LocalRateLimiter.class, filters(parse("--local-rate-limit-shadow",
                "--local-rate-limit", "1/s")).getLast()).shadow(), "the order of the flags does not matter");
    }

    @Test
    void addonsThatAnswerRequestsComeAfterTheLimiter(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("local.txt");
        Files.writeString(file, "local");
        List<HttpFiltersSource> filters = filters(parse("--local-rate-limit", "1/s",
                "--map-local", "|example.com/x|" + file));
        assertEquals(2, filters.size(), filters.toString());
        assertInstanceOf(LocalRateLimiter.class, filters.get(0));
        assertInstanceOf(MapLocal.class, filters.get(1));
    }

    @Test
    void badValuesAreRefused() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> parse("--local-rate-limit-shadow"));
        assertEquals("--local-rate-limit-shadow needs --local-rate-limit or local_rate_limit", e.getMessage());
        assertEquals("--local-rate-limit needs a value",
                assertThrows(IllegalArgumentException.class, () -> parse("--local-rate-limit")).getMessage());
        assertThrows(IllegalArgumentException.class, () -> parse("--local-rate-limit", "10"));
        assertThrows(IllegalArgumentException.class, () -> parse("--local-rate-limit", "10/1s,key=cookie"));
    }

    @Test
    void theShadowFlagPutsTheLimiterFromTheConfigInShadowMode(@TempDir Path dir) throws IOException {
        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, "local_rate_limit=5/1m,key=header:x-k,burst=8,headers\n");
        LocalRateLimiter enforcing = assertInstanceOf(LocalRateLimiter.class,
                filters(parse("--config", config.toString())).getLast());
        assertFalse(enforcing.shadow());

        List<HttpFiltersSource> filters = filters(parse("--config", config.toString(), "--local-rate-limit-shadow"));
        assertEquals(1, filters.stream().filter(LocalRateLimiter.class::isInstance).count(), filters.toString());
        LocalRateLimiter shadow = assertInstanceOf(LocalRateLimiter.class, filters.getLast());
        assertTrue(shadow.shadow(), "the flag overrides local_rate_limit_shadow, which defaults to false");
        assertEquals(8, shadow.maxTokens(), "the other settings are the config's");
        assertEquals(5, shadow.tokensPerFill());
        assertEquals(Duration.ofMinutes(1), shadow.fillInterval());
        assertTrue(shadow.responseHeaders());
    }

    @Test
    void thePropertiesConfigureALimiterAndTheFlagReplacesIt(@TempDir Path dir) throws IOException {
        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, """
                local_rate_limit=5/1m,key=user
                local_rate_limit_shadow=true
                """);
        LocalRateLimiter fromFile = assertInstanceOf(LocalRateLimiter.class,
                filters(parse("--config", config.toString())).getLast());
        assertEquals(5, fromFile.maxTokens());
        assertEquals(Duration.ofMinutes(1), fromFile.fillInterval());
        assertTrue(fromFile.shadow());

        List<HttpFiltersSource> replaced = filters(parse("--config", config.toString(), "--local-rate-limit", "7/1s"));
        assertEquals(1, replaced.stream().filter(LocalRateLimiter.class::isInstance).count(), replaced.toString());
        LocalRateLimiter flag = (LocalRateLimiter) replaced.getLast();
        assertNotSame(fromFile, flag);
        assertEquals(7, flag.maxTokens());
        assertFalse(flag.shadow(), "the flag's limiter is enforcing unless --local-rate-limit-shadow");

        Files.writeString(config, "local_rate_limit_shadow=true\n");
        assertEquals("local_rate_limit_shadow needs local_rate_limit",
                assertThrows(IllegalArgumentException.class, () -> parse("--config", config.toString())).getMessage());
        Files.writeString(config, "local_rate_limit_shadow=false\n");
        assertTrue(filters(parse("--config", config.toString())).stream().noneMatch(LocalRateLimiter.class::isInstance));
        Files.writeString(config, "local_rate_limit=often\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", config.toString()));
    }
}

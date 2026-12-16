package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.RetryPolicy.RetryOn;

/**
 * The retry policy's settings as Java, the CLI ({@code --retry-on} and the flags beside it), a
 * properties file and the admin listener's {@code /config_dump} give them: defaults, parsing and
 * validation.
 */
class RetryPolicyParseTest {

    private static PrintStream quiet() {
        return new PrintStream(OutputStream.nullOutputStream(), true, StandardCharsets.UTF_8);
    }

    private static RetryPolicy fromArgs(String... args) {
        try {
            return Launcher.parse(args, quiet()).bootstrap().getRetryPolicy();
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    @Test
    void theDefaultsAreEnvoys() {
        RetryPolicy p = RetryPolicy.builder().build();
        assertEquals(Set.of(), p.retryOn());
        assertEquals(1, p.numRetries());
        assertEquals(Optional.empty(), p.perTryTimeout());
        assertEquals(RetryBackoff.exponentialWithJitter(Duration.ofMillis(25), Duration.ofMillis(250)).unbudgeted(),
                p.backoff());
        assertEquals(RetryPolicy.defaultBackoff(), p.backoff());
        assertEquals(Set.of(), p.retriableStatusCodes());
        assertFalse(p.retryNonIdempotent());
        assertEquals(65536, p.maxReplayBytes());
    }

    @Test
    void retryOnTakesEnvoysNames() {
        assertEquals(EnumSet.allOf(RetryOn.class), RetryPolicy.parseRetryOn(
                "connect-failure,reset,refused-stream,5xx,gateway-error,retriable-status-codes,retriable-4xx"));
        assertEquals(EnumSet.of(RetryOn.FIVE_XX, RetryOn.CONNECT_FAILURE), RetryPolicy.parseRetryOn(" 5XX , Connect-Failure,"));
        assertEquals(EnumSet.noneOf(RetryOn.class), RetryPolicy.parseRetryOn(""));
        for (RetryOn on : RetryOn.values()) assertEquals(on, RetryOn.ofEnvoyName(on.envoyName()));
        IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class,
                () -> RetryPolicy.parseRetryOn("5xx,envoy-ratelimited"));
        assertTrue(unknown.getMessage().contains("envoy-ratelimited"), unknown.getMessage());
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.parseRetryOn("4xx"));
    }

    @Test
    void statusCodesAreValidated() {
        assertEquals(Set.of(409, 429, 503), RetryPolicy.parseStatusCodes("503, 429,409,"));
        assertEquals(Set.of(100, 599), RetryPolicy.parseStatusCodes("100,599"));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.parseStatusCodes("99"));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.parseStatusCodes("600"));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.parseStatusCodes("5xx"));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.builder().retriableStatusCodes(42));
    }

    @Test
    void theBackoffIsBaseAndMaxInMillis() {
        RetryBackoff b = RetryPolicy.parseBackoff("25,250");
        assertEquals(Duration.ofMillis(25), b.initial());
        assertEquals(Duration.ofMillis(250), b.max());
        assertTrue(b.jittered());
        assertTrue(b.isUnbudgeted());
        assertEquals(Duration.ofMillis(1000), RetryPolicy.parseBackoff("100").max(), "ten times the base, as Envoy");
        assertEquals(RetryBackoff.none(), RetryPolicy.parseBackoff("0"));
        assertEquals(RetryBackoff.none(), RetryPolicy.parseBackoff("0,0"));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.parseBackoff("250,25"));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.parseBackoff("0,10"));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.parseBackoff("-1,10"));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.parseBackoff("x"));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.parseBackoff("1,2,3"));
    }

    @Test
    void theBuilderValidatesAndRoundTrips() {
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.builder().numRetries(-1));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.builder().maxReplayBytes(-1));
        assertThrows(IllegalArgumentException.class, () -> RetryPolicy.builder().perTryTimeout(Duration.ofMillis(-1)));
        assertThrows(NullPointerException.class, () -> RetryPolicy.builder().backoff(null));
        assertEquals(Optional.empty(), RetryPolicy.builder().perTryTimeout(Duration.ZERO).build().perTryTimeout());
        assertEquals(0, RetryPolicy.builder().numRetries(0).build().numRetries(), "zero retries is allowed");

        RetryPolicy p = RetryPolicy.builder().retryOn(RetryOn.RESET, RetryOn.RETRIABLE_STATUS_CODES).numRetries(3)
                .perTryTimeout(Duration.ofMillis(750)).backoff(RetryBackoff.none()).retriableStatusCodes(503, 429)
                .retryNonIdempotent(true).maxReplayBytes(0).build();
        assertEquals(p, p.toBuilder().build());
        assertEquals(p.hashCode(), p.toBuilder().build().hashCode());
        assertNotEquals(p, p.toBuilder().numRetries(2).build());
        assertTrue(p.toString().contains("retry_on=reset,retriable-status-codes"), p.toString());
        assertThrows(UnsupportedOperationException.class, () -> p.retryOn().add(RetryOn.FIVE_XX));
    }

    @Test
    void theLauncherFlagsBuildOnePolicy() {
        assertNull(fromArgs(), "off unless a flag sets it");
        RetryPolicy p = fromArgs("--retry-on", "connect-failure,5xx", "--num-retries", "3", "--per-try-timeout", "750",
                "--retriable-status-codes", "429", "--retry-backoff", "10,100", "--retry-non-idempotent",
                "--retry-max-replay-bytes", "1024");
        assertEquals(EnumSet.of(RetryOn.CONNECT_FAILURE, RetryOn.FIVE_XX), p.retryOn());
        assertEquals(3, p.numRetries());
        assertEquals(Optional.of(Duration.ofMillis(750)), p.perTryTimeout());
        assertEquals(Set.of(429), p.retriableStatusCodes());
        assertEquals(Duration.ofMillis(10), p.backoff().initial());
        assertEquals(Duration.ofMillis(100), p.backoff().max());
        assertTrue(p.retryNonIdempotent());
        assertEquals(1024, p.maxReplayBytes());
        // One flag alone keeps the rest at their defaults.
        RetryPolicy one = fromArgs("--retry-on", "reset");
        assertEquals(RetryPolicy.builder().retryOn(RetryOn.RESET).build(), one);

        assertThrows(IllegalArgumentException.class, () -> fromArgs("--retry-on", "teapot"));
        assertThrows(IllegalArgumentException.class, () -> fromArgs("--num-retries", "-1"));
        assertThrows(IllegalArgumentException.class, () -> fromArgs("--per-try-timeout", "soon"));
        assertThrows(IllegalArgumentException.class, () -> fromArgs("--per-try-timeout", "-5"));
        assertThrows(IllegalArgumentException.class, () -> fromArgs("--retriable-status-codes", "1000"));
        assertThrows(IllegalArgumentException.class, () -> fromArgs("--retry-backoff", "100,10"));
        assertThrows(IllegalArgumentException.class, () -> fromArgs("--retry-max-replay-bytes", "-1"));
    }

    @Test
    void thePropertiesBuildOnePolicy(@TempDir Path dir) throws Exception {
        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, """
                retry_on = reset,gateway-error,retriable-4xx
                num_retries = 2
                per_try_timeout = 1500
                retriable_status_codes = 418
                retry_backoff = 50,500
                retry_non_idempotent = true
                retry_max_replay_bytes = 4096
                """);
        RetryPolicy p = TestBootstrap.bootstrapFromFile(config).getRetryPolicy();
        assertEquals(EnumSet.of(RetryOn.RESET, RetryOn.GATEWAY_ERROR, RetryOn.RETRIABLE_4XX), p.retryOn());
        assertEquals(2, p.numRetries());
        assertEquals(Optional.of(Duration.ofMillis(1500)), p.perTryTimeout());
        assertEquals(Set.of(418), p.retriableStatusCodes());
        assertEquals(Duration.ofMillis(50), p.backoff().initial());
        assertEquals(Duration.ofMillis(500), p.backoff().max());
        assertTrue(p.retryNonIdempotent());
        assertEquals(4096, p.maxReplayBytes());

        Path none = dir.resolve("none.properties");
        Files.writeString(none, "max_total_connections = 10\n");
        assertNull(TestBootstrap.bootstrapFromFile(none).getRetryPolicy());
        Path bad = dir.resolve("bad.properties");
        Files.writeString(bad, "retry_on = sometimes\n");
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrapFromFile(bad));
    }

    @Test
    void theConfigDumpShowsThePolicy() throws Exception {
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryOn.CONNECT_FAILURE, RetryOn.FIVE_XX).numRetries(2)
                .perTryTimeout(Duration.ofMillis(300)).retriableStatusCodes(429).build();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withRetryPolicy(policy).start();
        HttpProxyServer off = TestBootstrap.bootstrap().withPort(0).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .start();
        try {
            Map<?, ?> retry = (Map<?, ?>) bootstrap(proxy).get("retry_policy");
            assertEquals("connect-failure,5xx", retry.get("retry_on"));
            assertEquals(2L, ((Number) retry.get("num_retries")).longValue());
            assertEquals("PT0.3S", retry.get("per_try_timeout"));
            assertEquals(List.of(429L), ((List<?>) retry.get("retriable_status_codes")).stream()
                    .map(n -> ((Number) n).longValue()).toList());
            Map<?, ?> backOff = (Map<?, ?>) retry.get("retry_back_off");
            assertEquals("PT0.025S", backOff.get("base_interval"));
            assertEquals("PT0.25S", backOff.get("max_interval"));
            assertEquals(false, retry.get("retry_non_idempotent"));
            assertTrue(bootstrap(off).containsKey("retry_policy"));
            assertNull(bootstrap(off).get("retry_policy"), "none configured");
        } finally {
            proxy.abort();
            off.abort();
        }
    }

    private static Map<?, ?> bootstrap(HttpProxyServer proxy) throws Exception {
        String body;
        try (HttpClient http = HttpClient.newHttpClient()) {
            body = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.getAdminAddress().getPort()
                    + "/config_dump")).timeout(Duration.ofSeconds(15)).build(), HttpResponse.BodyHandlers.ofString()).body();
        }
        Map<?, ?> dump = (Map<?, ?>) AdminTest.Json.parse(body);
        return (Map<?, ?>) ((Map<?, ?>) ((List<?>) dump.get("configs")).get(0)).get("bootstrap");
    }
}

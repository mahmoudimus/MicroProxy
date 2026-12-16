package org.microproxy.otel;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.RedirectTarget;
import org.microproxy.TestBootstrap;
import org.microproxy.stats.StatsRegistry;

/**
 * The OTLP exporter never follows a redirect: a collector that answers an export with one has
 * refused it, and the server the redirect points to never gets the telemetry (which names the
 * proxy's routes, hosts and peers).
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class OtlpRedirectTest {

    @ParameterizedTest
    @ValueSource(ints = {301, 302, 307, 308})
    void aRedirectingCollectorIsAFailedExportAndNothingIsFollowed(int status) throws Exception {
        try (RedirectTarget collector = new RedirectTarget(status)) {
            StatsRegistry registry = StatsRegistry.builder().prefix("envoy").build();
            registry.counter("script.blocked", "Blocked requests").add(5);
            Telemetry telemetry = Telemetry.builder().endpoint("http://127.0.0.1:" + collector.port())
                    .traces(false).logs(false).metricInterval(Duration.ofHours(1))
                    .retry(2, Duration.ofMillis(10), Duration.ofMillis(20)).build();
            HttpProxyServer proxy = telemetry.install(TestBootstrap.bootstrap().withPort(0).withStats(registry)).start();
            try {
                telemetry.flush(Duration.ofSeconds(10));
                assertTrue(collector.redirects() >= 1, "the export reached the collector");
                assertEquals(0, collector.landings(), "the redirect was not followed");
            } finally {
                proxy.abort();
                telemetry.close();
            }
        }
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.UpstreamCluster.HealthCheck;
import org.microproxy.UpstreamCluster.HealthCheck.StatusRange;

/**
 * A cluster's active health check ({@link HealthCheck}) and its healthy panic threshold: the
 * builder, the text form both ways, the defaults, and the mistakes refused.
 */
class UpstreamClusterHealthCheckTest {

    private static final String ENDPOINTS = "web=http://10.0.0.1:80,10.0.0.2:80";

    @Test
    void anHttpCheckHasEnvoysDefaults() {
        HealthCheck c = HealthCheck.http("/healthz");
        assertEquals(HealthCheck.Type.HTTP, c.type());
        assertEquals("/healthz", c.path());
        assertNull(c.host());
        assertEquals(List.of(new StatusRange(200, 200)), c.expectedStatuses());
        assertEquals(Duration.ofSeconds(5), c.interval());
        assertEquals(Duration.ofSeconds(1), c.timeout());
        assertEquals(3, c.unhealthyThreshold());
        assertEquals(2, c.healthyThreshold());
        assertNull(c.send());
        assertEquals(List.of(), c.receive());
        assertTrue(c.uneject());
        assertTrue(c.expects(200));
        assertFalse(c.expects(204));
        assertEquals("type=http,path=/healthz", c.toString());
        UpstreamCluster cluster = UpstreamCluster.builder("web", "http").endpoint("10.0.0.1", 80).healthCheck(c).build();
        assertEquals(50, cluster.healthyPanicThreshold());
        assertEquals("web=http://10.0.0.1:80 health_check:type=http,path=/healthz", cluster.toString());
        assertNull(UpstreamCluster.parse(ENDPOINTS).healthCheck());
    }

    @Test
    void everySettingIsReadAndWrittenBack() {
        String text = ENDPOINTS + " health_check:type=http,path=/h?x=1,host=web.test:8080,expected_statuses=200-299;304,"
                + "interval_ms=2000,timeout_ms=500,unhealthy_threshold=5,healthy_threshold=1,uneject=false"
                + " healthy_panic_threshold:0";
        UpstreamCluster cluster = UpstreamCluster.parse(text);
        HealthCheck c = cluster.healthCheck();
        assertEquals("/h?x=1", c.path());
        assertEquals("web.test:8080", c.host());
        assertEquals(List.of(new StatusRange(200, 299), new StatusRange(304, 304)), c.expectedStatuses());
        assertTrue(c.expects(299) && c.expects(304) && !c.expects(300) && !c.expects(199));
        assertEquals(Duration.ofMillis(2000), c.interval());
        assertEquals(Duration.ofMillis(500), c.timeout());
        assertEquals(5, c.unhealthyThreshold());
        assertEquals(1, c.healthyThreshold());
        assertFalse(c.uneject());
        assertEquals(0, cluster.healthyPanicThreshold());
        assertEquals(text, cluster.toString());
        assertEquals(cluster, UpstreamCluster.parse(cluster.toString()));
        assertEquals(cluster.hashCode(), UpstreamCluster.parse(cluster.toString()).hashCode());
    }

    @Test
    void aTcpCheckSendsAndMatchesBytes() {
        UpstreamCluster cluster = UpstreamCluster.parse(ENDPOINTS
                + " health_check:type=tcp,send=50494e470d0a,receive=2b;504f4e47 healthy_panic_threshold:75");
        HealthCheck c = cluster.healthCheck();
        assertEquals(HealthCheck.Type.TCP, c.type());
        assertArrayEquals("PING\r\n".getBytes(StandardCharsets.US_ASCII), c.send());
        assertEquals(2, c.receive().size());
        assertArrayEquals("+".getBytes(StandardCharsets.US_ASCII), c.receive().get(0));
        assertArrayEquals("PONG".getBytes(StandardCharsets.US_ASCII), c.receive().get(1));
        assertEquals(List.of(), c.expectedStatuses());
        assertNull(c.path());
        assertEquals(ENDPOINTS + " health_check:type=tcp,send=50494e470d0a,receive=2b;504f4e47"
                + " healthy_panic_threshold:75", cluster.toString());
        assertEquals("type=tcp", HealthCheck.tcp().toString());
        // (Copies: the check cannot be changed through them.)
        c.send()[0] = 0;
        c.receive().get(0)[0] = 0;
        assertArrayEquals("PING\r\n".getBytes(StandardCharsets.US_ASCII), c.send());
        assertArrayEquals("+".getBytes(StandardCharsets.US_ASCII), c.receive().get(0));
    }

    @Test
    void equalityCoversEverySetting() {
        HealthCheck base = HealthCheck.http("/h");
        List<HealthCheck> others = List.of(HealthCheck.http("/i"), HealthCheck.tcp(), base.withHost("h"),
                base.withExpectedStatuses(List.of(new StatusRange(200, 204))), base.withInterval(Duration.ofSeconds(6)),
                base.withTimeout(Duration.ofMillis(900)), base.withUnhealthyThreshold(4), base.withHealthyThreshold(3),
                base.withUneject(false), base.withSni("api.test"), HealthCheck.tcp().withSend(new byte[] {1}),
                HealthCheck.tcp().withReceive(List.of(new byte[] {1})), HealthCheck.grpc());
        HealthCheck grpc = HealthCheck.grpc();
        for (HealthCheck o : List.of(grpc.withServiceName("a"), grpc.withAuthority("a"), grpc.withSni("a.test"))) {
            assertNotEquals(grpc, o, o.toString());
            assertNotEquals(grpc.hashCode(), o.hashCode(), o.toString());
        }
        assertEquals(grpc.withServiceName("a").withAuthority("b"), grpc.withServiceName("a").withAuthority("b"));
        assertNotEquals(grpc.withServiceName("a"), grpc.withAuthority("a"));
        for (HealthCheck o : others) assertNotEquals(base, o, o.toString());
        assertNotEquals(HealthCheck.tcp().withSend(new byte[] {1}), HealthCheck.tcp().withSend(new byte[] {2}));
        assertNotEquals(HealthCheck.tcp().withReceive(List.of(new byte[] {1})),
                HealthCheck.tcp().withReceive(List.of(new byte[] {1}, new byte[] {2})));
        assertEquals(HealthCheck.tcp().withSend(new byte[] {1}), HealthCheck.tcp().withSend(new byte[] {1}));
        assertEquals(HealthCheck.tcp().withReceive(List.of(new byte[] {1})).hashCode(),
                HealthCheck.tcp().withReceive(List.of(new byte[] {1})).hashCode());
        UpstreamCluster one = UpstreamCluster.parse(ENDPOINTS + " health_check:type=tcp");
        assertNotEquals(UpstreamCluster.parse(ENDPOINTS), one);
        assertNotEquals(one, UpstreamCluster.parse(ENDPOINTS + " health_check:type=tcp healthy_panic_threshold:10"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "type=udp|unknown health check type",
        "path=/h|starts with type=http, type=tcp or type=grpc",
        "type=grpc,path=/h|only an HTTP health check has a path",
        "type=tcp,path=/h|only an HTTP health check has a path",
        "type=grpc,host=a|only an HTTP health check has a host",
        "type=grpc,send=00|only a TCP health check has a payload to send",
        "type=grpc,expected_statuses=200|only an HTTP health check has expected statuses",
        "type=http,path=/h,service_name=a|only a gRPC health check has a service name",
        "type=tcp,authority=a|only a gRPC health check has an authority",
        "type=grpc,service_name=|service name is 1 to 1024",
        "type=grpc,service_name=a b|option 2: not an option",
        "type=grpc,authority=a/b|not a health check's authority",
        "type=grpc,authority=|not a health check's authority",
        "type=http|has a path=",
        "type=http,path=h|starts with /",
        "type=http,path=/a b|option 2: not an option",
        "type=http,path=/h,path=/i|path is given twice",
        "type=http,path=/h,colour=red|not a health check's setting",
        "type=http,path=/h,host|is key=value",
        "type=http,path=/h,host=a/b|not a health check's host",
        "type=http,path=/h,send=00|only a TCP health check has a payload to send",
        "type=tcp,host=a|only an HTTP health check has a host",
        "type=tcp,expected_statuses=200|only an HTTP health check has expected statuses",
        "type=http,path=/h,expected_statuses=99|a range of statuses is from 100 to 599",
        "type=http,path=/h,expected_statuses=300-200|in order",
        "type=http,path=/h,expected_statuses=600|from 100 to 599",
        "type=http,path=/h,expected_statuses=|invalid status",
        "type=http,path=/h,interval_ms=99|interval is 100 ms to 1 hour",
        "type=http,path=/h,interval_ms=3600001|interval is 100 ms to 1 hour",
        "type=http,path=/h,timeout_ms=0|timeout is 1 ms",
        "type=http,path=/h,interval_ms=500,timeout_ms=501|longer than its interval",
        "type=http,path=/h,unhealthy_threshold=0|unhealthy threshold is 1 to 1000",
        "type=http,path=/h,healthy_threshold=1001|healthy threshold is 1 to 1000",
        "type=http,path=/h,uneject=yes|uneject is true or false",
        "type=tcp,send=0|not hexadecimal bytes",
        "type=tcp,send=zz|not hexadecimal bytes",
        "type=tcp,receive=00;|not hexadecimal bytes",
        "type=http,path=/h,interval_ms=-5|invalid interval_ms",
    })
    void mistakesAreRefused(String check, String message) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> UpstreamCluster.parse(ENDPOINTS + " health_check:" + check));
        assertTrue(e.getMessage().contains(message), e.getMessage());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "healthy_panic_threshold:101|healthy panic threshold is 0 to 100",
        "healthy_panic_threshold:-1|invalid healthy_panic_threshold",
        "health_check:type=tcp|health_check is given twice",
    })
    void clusterOptionMistakesAreRefused(String option, String message) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> UpstreamCluster.parse(ENDPOINTS + " health_check:type=tcp " + option));
        assertTrue(e.getMessage().contains(message), e.getMessage());
    }

    /**
     * A path has no {@code ,}, which separates a check's settings in its text: a check written back
     * as text reads back the same.
     */
    @Test
    void aPathHasNoComma() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> HealthCheck.http("/a,b"));
        assertTrue(e.getMessage().contains("no ','"), e.getMessage());
        HealthCheck escaped = HealthCheck.http("/a%2Cb?x=1;y=2");
        assertEquals(escaped, HealthCheck.parse(escaped.toString()));
    }

    /**
     * An https cluster's check may name the TLS server name its checks send and check the
     * certificate against: a host name, written back as it is read; no other cluster's may.
     */
    @Test
    void anHttpsClustersCheckMayNameItsTlsServerName() {
        String https = "web=https://10.0.0.1:443";
        UpstreamCluster c = UpstreamCluster.parse(https + " health_check:type=http,path=/h,sni=API.test");
        assertEquals("api.test", c.healthCheck().sni());
        assertEquals("type=http,path=/h,sni=api.test", c.healthCheck().toString());
        assertEquals(c, UpstreamCluster.parse(c.toString()));
        assertEquals("api.test", UpstreamCluster.parse(https + " health_check:type=tcp,sni=api.test").healthCheck().sni());
        assertNull(HealthCheck.http("/h").sni());
        IllegalArgumentException ip = assertThrows(IllegalArgumentException.class,
                () -> UpstreamCluster.parse(https + " health_check:type=http,path=/h,sni=10.0.0.1"));
        assertTrue(ip.getMessage().contains("SNI carries host names"), ip.getMessage());
        IllegalArgumentException plain = assertThrows(IllegalArgumentException.class,
                () -> UpstreamCluster.parse(ENDPOINTS + " health_check:type=http,path=/h,sni=api.test"));
        assertTrue(plain.getMessage().contains("only an https cluster's has"), plain.getMessage());
    }

    /**
     * A gRPC check asks about a service, the whole server by default, with an authority, the
     * member's by default; only of a cluster whose members speak HTTP/2, h2c or https.
     */
    @Test
    void aGrpcCheckNamesItsServiceAndAuthority() {
        HealthCheck plain = HealthCheck.grpc();
        assertEquals(HealthCheck.Type.GRPC, plain.type());
        assertNull(plain.serviceName());
        assertNull(plain.authority());
        assertNull(plain.path());
        assertEquals(List.of(), plain.expectedStatuses());
        assertEquals("type=grpc", plain.toString());
        String text = "web=h2c://10.0.0.1:50051 health_check:type=grpc,service_name=pkg.v1.Service,"
                + "authority=api.test:443,interval_ms=2000";
        UpstreamCluster cluster = UpstreamCluster.parse(text);
        HealthCheck c = cluster.healthCheck();
        assertEquals("pkg.v1.Service", c.serviceName());
        assertEquals("api.test:443", c.authority());
        assertEquals(text, cluster.toString());
        assertEquals(cluster, UpstreamCluster.parse(cluster.toString()));
        UpstreamCluster https = UpstreamCluster.parse("web=https://10.0.0.1:443 health_check:type=GRPC,sni=api.test");
        assertEquals("type=grpc,sni=api.test", https.healthCheck().toString());
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> UpstreamCluster.parse(ENDPOINTS + " health_check:type=grpc"));
        assertTrue(e.getMessage().contains("needs HTTP/2: an h2c or https cluster's"), e.getMessage());
        HealthCheck.grpc().withServiceName("s".repeat(HealthCheck.MAX_SERVICE_NAME));
        assertThrows(IllegalArgumentException.class,
                () -> HealthCheck.grpc().withServiceName("s".repeat(HealthCheck.MAX_SERVICE_NAME + 1)));
        assertThrows(IllegalArgumentException.class, () -> HealthCheck.grpc().withServiceName("a,b"));
        assertThrows(IllegalArgumentException.class, () -> HealthCheck.grpc().withServiceName("caf\u00e9"));
        assertThrows(IllegalArgumentException.class, () -> HealthCheck.grpc().withAuthority("a b"));
    }

    @Test
    void aPanicThresholdNeedsACheck() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> UpstreamCluster.parse(ENDPOINTS + " healthy_panic_threshold:20"));
        assertTrue(e.getMessage().contains("only a cluster with a health check has"), e.getMessage());
    }

    @Test
    void payloadsAreBounded() {
        byte[] max = new byte[HealthCheck.MAX_PAYLOAD];
        HealthCheck.tcp().withSend(max);
        assertThrows(IllegalArgumentException.class, () -> HealthCheck.tcp().withSend(new byte[max.length + 1]));
        assertThrows(IllegalArgumentException.class, () -> HealthCheck.tcp().withSend(new byte[0]));
        HealthCheck.tcp().withReceive(List.of(new byte[2048], new byte[2048]));
        assertThrows(IllegalArgumentException.class,
                () -> HealthCheck.tcp().withReceive(List.of(new byte[2048], new byte[2049])));
        assertThrows(IllegalArgumentException.class, () -> HealthCheck.tcp().withReceive(List.of(new byte[0])));
        assertThrows(IllegalArgumentException.class, () -> HealthCheck.http("/" + "a".repeat(2048)));
        HealthCheck.http("/" + "a".repeat(2047));
        assertThrows(IllegalArgumentException.class,
                () -> HealthCheck.http("/h").withExpectedStatuses(List.of()));
        assertThrows(IllegalArgumentException.class, () -> HealthCheck.http("/h").withExpectedStatuses(
                java.util.Collections.nCopies(17, new StatusRange(200, 200))));
        assertThrows(IllegalArgumentException.class, () -> HealthCheck.http("/h").withInterval(Duration.ofNanos(100_000_001)));
    }
}

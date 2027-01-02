package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.DestinationPolicy.Reason;

/**
 * Every reason a destination or a request can be denied for is a counter ({@code
 * destination.denied.<reason>}), is exported by the stats endpoint in both formats, and is in the
 * reference: the list in the docs is the enum's, so a reason added without the docs fails here.
 */
class DenialCountersExportTest {

    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
    }

    private static List<String> deniedReasons() {
        List<String> reasons = new ArrayList<>();
        for (Reason r : Reason.values()) {
            if (r.denied()) reasons.add(r.code());
        }
        return reasons;
    }

    private String admin(String path) throws Exception {
        InetSocketAddress a = proxy.getAdminAddress();
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + a.getPort() + path))
                .timeout(Duration.ofSeconds(15)).build(), HttpResponse.BodyHandlers.ofString()).body();
    }

    @Test
    void everyDeniedReasonIsACounterInTheRegistryAndBothStatsFormats() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withAdmin(new InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), 0)).start();
        List<String> reasons = deniedReasons();
        assertTrue(reasons.containsAll(List.of("connect_port", "connect_ip_literal", "own_platform", "self_destination",
                "credential_source", "credential_upstream", "userinfo", "malformed_host")), reasons.toString());
        String text = admin("/stats?filter=destination%5C.denied");
        String json = admin("/stats?format=json&filter=destination%5C.denied");
        String prometheus = admin("/stats/prometheus?filter=destination%5C.denied");
        // (These are of a proxy with groups only.)
        List<String> ofGroups = List.of("another_group", "not_listed", "no_answer");
        assertTrue(reasons.containsAll(ofGroups), reasons.toString());
        for (String reason : ofGroups) assertFalse(text.contains(reason) || prometheus.contains(reason), reason + " without groups:\n" + text);
        for (String reason : reasons) {
            if (ofGroups.contains(reason)) continue;
            assertNotNull(proxy.getStats().get("destination.denied." + reason), reason + " is a registered counter");
            assertTrue(text.contains("destination.denied." + reason + ": 0"), reason + " in /stats:\n" + text);
            assertTrue(json.contains("\"destination.denied." + reason + "\""), reason + " in /stats?format=json");
            assertTrue(prometheus.contains("envoy_destination_denied_" + reason + " 0\n"), reason + " in /stats/prometheus");
        }
        assertTrue(text.contains("destination.denied: 0"), text);
        // the other decisions are exported too
        String auth = admin("/stats?filter=%5Eauth%5C.");
        for (String name : List.of("auth.failures", "auth.failures.missing", "auth.failures.rejected", "auth.failures.access_denied")) {
            assertTrue(auth.contains(name + ": 0"), name + "\n" + auth);
        }
        String hosts = admin("/stats?filter=%5Ehost%5C.mismatch");
        for (String name : List.of("host.mismatch", "host.mismatch.mitm", "host.mismatch.transparent_tls", "host.mismatch.transparent_quic")) {
            assertTrue(hosts.contains(name + ": 0"), name + "\n" + hosts);
        }
        assertFalse(hosts.contains("host.mismatch.group"), hosts);
    }

    @Test
    void aDenialIsCountedInTheTotalAndItsReasonAndExported() throws Exception {
        proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withAdmin(new InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), 0)).start();
        String answer = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 403"), answer);
        assertTrue(admin("/stats?filter=destination%5C.denied").contains("destination.denied.loopback: 1"));
        assertTrue(admin("/stats/prometheus?filter=destination%5C.denied").contains("envoy_destination_denied_loopback 1\n"));
        assertTrue(admin("/stats/prometheus?usedonly&filter=destination%5C.denied").contains("envoy_destination_denied 1\n"));
        assertFalse(admin("/stats/prometheus?usedonly&filter=destination%5C.denied").contains("envoy_destination_denied_private_network"));
    }

    @Test
    void everyDeniedReasonIsInTheStatsReferenceAndTheSecurityGuide() throws Exception {
        Path docs = DocsDriftTest.docsDir();
        String stats = Files.readString(docs.resolve("reference/stats.md"));
        String security = Files.readString(docs.resolve("security.md"));
        // the row of destination.denied.<reason> lists them all
        String row = stats.lines().filter(l -> l.contains("`destination.denied.<reason>`")).findFirst().orElseThrow();
        for (String reason : deniedReasons()) {
            assertTrue(row.contains("`" + reason + "`"), "reference/stats.md does not list the reason " + reason);
        }
        for (String reason : List.of("credential_source", "credential_upstream")) {
            assertTrue(security.contains(reason), "security.md does not explain " + reason);
        }
        // and the families this change added
        for (String name : List.of("auth.failures", "credential.<name>.rq_total", "credential.other", "host.mismatch")) {
            assertTrue(stats.contains(name), "reference/stats.md does not list " + name);
        }
    }
}

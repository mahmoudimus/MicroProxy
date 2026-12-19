package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.stats.StatsRegistry;

/**
 * The bound on clusters with stats of their own ({@link ProxyStats.ClusterTable}): servers and
 * chained proxies share {@code other}, or evict the least recently used, past it; a reverse
 * proxy's clusters neither count against it nor are evicted.
 */
class ClusterTableTest {

    @Test
    void theReverseProxysClustersAreOutsideTheBound() {
        StatsRegistry registry = StatsRegistry.builder().maxClusters(1).build();
        ProxyStats.ClusterTable table = new ProxyStats.ClusterTable(registry, null);
        ProxyStats.ClusterStats api = table.get("api", ProxyStats.ROUTES);
        ProxyStats.ClusterStats web = table.get("web", ProxyStats.ROUTES);
        ProxyStats.ClusterStats host = table.get("a_example_80", "host");
        assertEquals(3, table.size(), "two routes' clusters and one server: the server is the one the bound allows");
        assertEquals("other", table.get("b_example_80", "host").name, "the second server is past it");
        assertSame(api, table.get("api", ProxyStats.ROUTES));
        assertSame(web, table.get("web", ProxyStats.ROUTES));
        assertSame(host, table.get("a_example_80", "host"));
    }

    @Test
    void theLeastRecentlyUsedEvictedIsNeverAReverseProxysCluster() {
        StatsRegistry registry = StatsRegistry.builder().maxClusters(1)
                .clusterOverflow(StatsRegistry.Overflow.LRU).build();
        ProxyStats.ClusterTable table = new ProxyStats.ClusterTable(registry, null);
        ProxyStats.ClusterStats api = table.get("api", ProxyStats.ROUTES);
        ProxyStats.ClusterStats a = table.get("a_example_80", "host");
        // (api is the least recently used of all.)
        ProxyStats.ClusterStats b = table.get("b_example_80", "host");
        assertEquals(List.of("api", "b_example_80"), table.list().stream().map(ProxyStats.Cluster::name).toList());
        assertSame(api, table.get("api", ProxyStats.ROUTES), "kept");
        assertNotSame(a, table.get("a_example_80", "host"), "evicted, and back from zero");
        assertEquals(List.of("a_example_80", "api"), table.list().stream().map(ProxyStats.Cluster::name).toList());
        assertNotSame(b, table.get("b_example_80", "host"));
    }
}

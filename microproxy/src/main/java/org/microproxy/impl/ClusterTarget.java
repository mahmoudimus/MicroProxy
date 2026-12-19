package org.microproxy.impl;

import java.util.BitSet;
import java.util.function.Predicate;
import org.microproxy.ReverseProxyMode;

/**
 * Where a request routed to a cluster goes now: its endpoint, counted there as in progress, and the
 * scope in which the exchange's thread may connect to exactly that {@code host:port} as the
 * operator's own destination ({@link DestinationGuard#operator}). A retry moves it on ({@link
 * #next}); closing it, however the exchange ends, gives both back. Used by the exchange's thread
 * only.
 */
final class ClusterTarget implements AutoCloseable {

    private final ClusterBalancer cluster;
    private final DestinationGuard destinations;
    private final long hash;
    private final BitSet tried = new BitSet();
    private ClusterBalancer.Lease lease;
    private DestinationGuard.Scope scope = DestinationGuard.Scope.NONE;

    ClusterTarget(ClusterBalancer cluster, DestinationGuard destinations) {
        this(cluster, destinations, 0L);
    }

    ClusterTarget(ClusterBalancer cluster, DestinationGuard destinations, long hash) {
        this.cluster = cluster;
        this.destinations = destinations;
        this.hash = hash;
    }

    ClusterBalancer cluster() {
        return cluster;
    }

    /** The endpoint picked last. */
    ReverseProxyMode endpoint() {
        return lease.endpoint();
    }

    /**
     * Picks an endpoint, one not tried yet if any is in service, and leaves the one before.
     *
     * @param inService whether a {@code host:port} may be used now
     * @return whether there was one; if not, the request has no endpoint
     */
    boolean next(Predicate<String> inService) {
        // (Left first, so that its own request does not count against an endpoint picked again.)
        close();
        lease = cluster.pick(tried, inService, hash);
        if (lease == null) return false;
        tried.set(lease.index());
        scope = destinations.operator(lease.endpoint().host(), lease.endpoint().port());
        return true;
    }

    @Override
    public void close() {
        scope.close();
        scope = DestinationGuard.Scope.NONE;
        if (lease != null) lease.close();
    }
}

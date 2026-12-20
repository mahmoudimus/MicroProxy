package org.microproxy.impl;

import java.util.HashSet;
import java.util.Set;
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
    /** The request's hash, for a cluster that balances by hash. */
    private final RequestHash hash;
    /** The members tried, by {@code host:port}: the members may change between tries. */
    private final Set<String> tried = new HashSet<>();
    private ClusterBalancer.Lease lease;
    private DestinationGuard.Scope scope = DestinationGuard.Scope.NONE;

    ClusterTarget(ClusterBalancer cluster, DestinationGuard destinations) {
        this(cluster, destinations, RequestHash.NONE);
    }

    ClusterTarget(ClusterBalancer cluster, DestinationGuard destinations, RequestHash hash) {
        this.cluster = cluster;
        this.destinations = destinations;
        this.hash = hash;
    }

    ClusterBalancer cluster() {
        return cluster;
    }

    /** The member picked last: where its connection goes. */
    ReverseProxyMode endpoint() {
        return lease.endpoint();
    }

    /** The member picked last. */
    ClusterBalancer.Member member() {
        return lease.member();
    }

    /**
     * Whether the member picked last may still be picked: it is one of the cluster's now (its address
     * did not leave, nor is it now another name's, {@link ClusterDns}), and healthy if the cluster's
     * checks count now ({@link ClusterBalancer#eligible}).
     */
    boolean memberEligible() {
        return lease == null || cluster.eligible(lease.member());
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
        // (A retry goes by the same hash, to another member where there is one.)
        lease = cluster.pick(tried, inService, hash.hash(), hash.present());
        if (lease == null) return false;
        ClusterBalancer.Member member = lease.member();
        tried.add(member.key());
        // (An address a name was looked up to is the operator's destination as that name's: see DestinationGuard#member.)
        scope = member.name() == null ? destinations.operator(member.mode().host(), member.mode().port())
                : destinations.member(member.name(), member.mode().host(), member.mode().port());
        return true;
    }

    @Override
    public void close() {
        scope.close();
        scope = DestinationGuard.Scope.NONE;
        if (lease != null) lease.close();
    }
}

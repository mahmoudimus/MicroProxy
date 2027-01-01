package org.microproxy.impl;

import java.util.HashSet;
import java.util.Set;
import java.util.function.Predicate;
import org.microproxy.ReverseProxyMode;
import org.microproxy.impl.ScopedState.Within;

/**
 * Where a request routed to a cluster goes now: its endpoint, counted there as in progress. What is
 * run {@link #within} it may connect to exactly that {@code host:port} as the operator's own
 * destination ({@link DestinationGuard#operator}). A retry moves it on ({@link #next}); closing it,
 * however the exchange ends, gives the endpoint back. Used by the exchange's thread only.
 */
final class ClusterTarget implements AutoCloseable {

    private ClusterBalancer cluster;
    private final DestinationGuard destinations;
    /** The request's hash, for a cluster that balances by hash. */
    private final RequestHash hash;
    /** The members tried, by {@code host:port}: the members may change between tries. */
    private final Set<String> tried = new HashSet<>();
    private ClusterBalancer.Lease lease;
    /** The member picked last as the operator's destination; none between two members. */
    private DestinationGuard.Own own = DestinationGuard.Own.NONE;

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

    /** The settings that have {@link #cluster}, if a reload has it instead of the one before; null for the request's own. */
    private LiveSettings by;
    /** {@link #by} while a member picked by them is the target; null else. */
    private LiveSettings judgedBy;

    /**
     * {@return what a request of {@code flow}'s, which goes by {@code live}, is run with: wherever this has it go meanwhile is the
     * operator's own destination, judged by the settings that say so}
     */
    Within within(DecisionLog decisions, ClientFlowContext flow, LiveSettings live) {
        return decisions.enterWith(flow, live, () -> judgedBy).and(() -> destinations.operators(() -> own));
    }

    /**
     * The next member is one of {@code cluster}'s, which other settings have than the request goes by. While it is the target,
     * destinations are judged by those, as they are what says that it is the operator's own.
     */
    void follow(ClusterBalancer cluster, LiveSettings by) {
        this.cluster = cluster;
        this.by = by;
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
     * Picks an endpoint, one not tried yet if any is in service, and leaves the one before. Called {@link #within} this.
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
        judgedBy = by;
        own = member.name() == null ? destinations.ownOperator(member.mode().host(), member.mode().port())
                : destinations.ownMember(member.name(), member.mode().host(), member.mode().port());
        return true;
    }

    @Override
    public void close() {
        own = DestinationGuard.Own.NONE;
        judgedBy = null;
        if (lease != null) lease.close();
    }
}

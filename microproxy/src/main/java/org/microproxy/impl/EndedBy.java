package org.microproxy.impl;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * Who ended a connection or a stream: its peer, or this proxy. Whoever finds the peer's end says so, and so does
 * whoever is about to close, before it does or says anything to the peer about it. The first counts, and everything
 * that asks gets that one answer from then on.
 */
final class EndedBy {

    enum Side { PEER, PROXY }

    private final AtomicReference<Side> first = new AtomicReference<>();
    private final Supplier<Side> carrier;

    /**
     * @param carrier says who ended what this runs in, such as a stream's connection, or null while it is open: what
     *     has not ended by itself before is ended by that side
     */
    EndedBy(Supplier<Side> carrier) {
        this.carrier = carrier;
    }

    /** {@code side}, never null, ends it, unless it, or its carrier, has ended. Returns who did. */
    Side by(Side side) {
        Objects.requireNonNull(side, "side");
        Side before = get();
        return before != null ? before : decide(side);
    }

    /** Who ended it, or its carrier; null while nobody has. */
    Side get() {
        Side side = first.get();
        if (side != null) return side;
        Side carriers = carrier.get();
        return carriers == null ? null : decide(carriers);
    }

    private Side decide(Side side) {
        return first.compareAndSet(null, side) ? side : first.get();
    }
}

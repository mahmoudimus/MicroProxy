package org.microproxy.impl;

import org.microproxy.FlowContext;

/** What the trackers' byte accounting of a flow is, for the tests of {@code org.microproxy}. */
public final class TrackedBytesProbe {

    private TrackedBytesProbe() {}

    /**
     * Tells {@code hook} the stream of each frame an HTTP/2 client connection reads, on its reading
     * thread, once the frame has been acted on (its stream opened, its exchange started); null for
     * none.
     */
    public static void onDispatched(java.util.function.IntConsumer hook) {
        Http2Connection.dispatched = hook == null ? id -> {} : hook;
    }

    /** Whether {@code flow}, a stream's, keeps an account of its bytes for the trackers. */
    public static boolean accounted(FlowContext flow) {
        return flow instanceof ClientFlowContext f && f.trackedBytes() != null;
    }
}

package org.microproxy.impl;

import org.microproxy.FlowContext;

/** What the trackers' byte accounting of a flow is, for the tests of {@code org.microproxy}. */
public final class TrackedBytesProbe {

    private TrackedBytesProbe() {}

    /** Whether {@code flow}, a stream's, keeps an account of its bytes for the trackers. */
    public static boolean accounted(FlowContext flow) {
        return flow instanceof ClientFlowContext f && f.trackedBytes() != null;
    }
}

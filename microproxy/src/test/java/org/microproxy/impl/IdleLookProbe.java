package org.microproxy.impl;

import org.microproxy.FlowContext;

/** The look at an idle server connection ({@link ServerConnection#checkStillOpen}), for tests elsewhere. */
public final class IdleLookProbe {

    private static final long DEFAULT = ServerConnection.lookAfterNanos;

    private IdleLookProbe() {}

    /** Has every connection looked at, however short it was idle; or, with false, as by default. */
    public static void always(boolean always) {
        ServerConnection.lookAfterNanos = always ? 0 : DEFAULT;
    }

    /** The proxy's port of the server connection {@code flow} uses. */
    public static int localPort(FlowContext flow) {
        return ((ClientFlowContext) flow).upstreamLocalAddress().getPort();
    }
}

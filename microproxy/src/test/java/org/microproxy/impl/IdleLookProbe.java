package org.microproxy.impl;

import java.io.IOException;
import org.microproxy.FlowContext;
import org.microproxy.TestSupport;

/** The look at an idle server connection ({@link ServerConnection#checkStillOpen}), for tests elsewhere. */
public final class IdleLookProbe {

    private static final long DEFAULT = ServerConnection.lookAfterNanos;

    private IdleLookProbe() {}

    /** Has every connection looked at, however short it was idle; or, with false, as by default. */
    public static void always(boolean always) {
        ServerConnection.lookAfterNanos = always ? 0 : DEFAULT;
    }

    /**
     * Waits until {@code n} connections kept to the server at {@code port} show that it has closed them. That may be some
     * time after it did, on a busy machine.
     */
    public static void awaitClosed(int port, int n) {
        TestSupport.eventually("the proxy can see that its server closed " + n, () -> ServerConnection.IdleSweeper.IDLE.stream()
                .filter(c -> c.hostAndPort.endsWith(":" + port) && ended(c)).count() >= n);
    }

    /** The read of {@link ServerConnection#checkStillOpen}, which finds the end again. */
    private static boolean ended(ServerConnection c) {
        try {
            return c.awaitResponse(1) && c.in.buffered() == 0;
        } catch (IOException e) {
            return true;
        }
    }

    /** The proxy's port of the server connection {@code flow} uses. */
    public static int localPort(FlowContext flow) {
        return ((ClientFlowContext) flow).upstreamLocalAddress().getPort();
    }
}

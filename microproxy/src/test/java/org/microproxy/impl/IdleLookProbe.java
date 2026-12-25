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

    /** Runs {@code before} ahead of each read with a deadline, of a TLS connection; null for nothing. */
    public static void beforeRead(Runnable before) {
        DeadlineInput.beforeRead = before;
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

    /** How long a record that has begun may take in a look at a connection: 0 for what it is by default. */
    public static void recordMillis(int millis) {
        ServerConnection.recordMillis = millis == 0 ? ServerConnection.RECORD_MILLIS : millis;
    }

    /** Waits {@code millis} for the server at {@code port} to send something on the connection kept to it. */
    public static boolean awaitResponse(int port, int millis) throws java.io.IOException {
        return kept(port).orElseThrow().awaitResponse(millis);
    }

    /** Waits until a connection to the server at {@code port} is kept: the client may have its answer before that. */
    public static void awaitKept(int port) {
        TestSupport.eventually("a connection is kept", () -> kept(port).isPresent());
    }

    private static java.util.Optional<ServerConnection> kept(int port) {
        return ServerConnection.IdleSweeper.IDLE.stream().filter(c -> c.hostAndPort.endsWith(":" + port)).findFirst();
    }

    /** The proxy's port of the server connection {@code flow} uses. */
    public static int localPort(FlowContext flow) {
        return ((ClientFlowContext) flow).upstreamLocalAddress().getPort();
    }
}

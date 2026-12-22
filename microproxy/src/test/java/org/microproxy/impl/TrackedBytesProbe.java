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

    /**
     * Runs {@code hook} after each write of the proxy's HTTP/2 connections to servers ({@code
     * upstream}), or else of those to clients, once it is on its way and before the writer lets go,
     * with its stream (0 for none); null for none.
     */
    public static void onWrote(boolean upstream, java.util.function.IntConsumer hook) {
        Http2Endpoint.wrote = hook == null ? (endpoint, stream) -> {} : (endpoint, stream) -> {
            if (endpoint instanceof Http2UpstreamConnection == upstream) hook.accept(stream);
        };
    }

    /** Whether {@code flow}, a stream's, keeps an account of its bytes for the trackers. */
    public static boolean accounted(FlowContext flow) {
        return flow instanceof ClientFlowContext f && f.trackedBytes() != null;
    }
}

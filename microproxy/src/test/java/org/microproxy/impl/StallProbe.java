package org.microproxy.impl;

import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

/** What tests need to know of, and do to, a server that stops reading. */
public final class StallProbe {

    private static final long USUAL = ClientConnection.answerBeforeStallNanos;

    private StallProbe() {}

    /** How long the answer of a server that stopped reading may take; null for the usual time. */
    public static void answerBeforeStall(Duration time) {
        ClientConnection.answerBeforeStallNanos = time == null ? USUAL : time.toNanos();
    }

    /** Runs {@code hook} as the wait for such an answer begins; null for none. */
    public static void onAnswerBeforeStall(Runnable hook) {
        ClientConnection.answerBeforeStallAwaited = hook;
    }

    /** How the next write to an HTTP/2 server fails. */
    public enum Failure {
        /** As the connection that carries this one stalls. */
        CARRIER_STALLED,
        /** As the connection closes since the write before it stalled. */
        ANOTHER_STALLED
    }

    /** Has the next write to an HTTP/2 server fail; null for none. */
    public static void nextWriteFails(Failure failure) {
        AtomicBoolean done = new AtomicBoolean();
        Http2Endpoint.writing = failure == null ? (endpoint, opening) -> { } : (endpoint, opening) -> {
            if (!(endpoint instanceof Http2UpstreamConnection) || !opening || !done.compareAndSet(false, true)) return;
            BoundedOutput.Stalled stalled = new BoundedOutput.Stalled("no window");
            if (failure == Failure.ANOTHER_STALLED) {
                endpoint.writeStall = new Http2Endpoint.WriteStall(endpoint.writeStartedNanos - 1, stalled);
                StallProbe.<RuntimeException>fail(new IOException("Broken pipe"));
            }
            StallProbe.<RuntimeException>fail(stalled);
        };
    }

    @SuppressWarnings("unchecked")
    private static <E extends Throwable> void fail(IOException e) throws E {
        throw (E) e;
    }
}

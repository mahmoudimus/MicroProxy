package org.microproxy.impl;

import java.time.Duration;

/** Lets tests delay the relaying of a request's body, and say when an unfinished request is overdue. */
public final class UploadProbe {

    private UploadProbe() {}

    /** Runs {@code hook} before each relay of a request's body first reads the client; null for none. */
    public static void pumpStarted(Runnable hook) {
        ClientConnection.pumpStarted = hook;
    }

    /** Sets {@link UploadTurns#openNanos} and {@link UploadTurns#crossedNanos}. */
    public static void overdue(Duration open, Duration crossed) {
        UploadTurns.openNanos = open.toNanos();
        UploadTurns.crossedNanos = crossed.toNanos();
    }

    /** Runs {@code hook} as a stream (true) or an HTTP/3 connection to a server (false) learns that the connection ended; null for none. */
    public static void ending(java.util.function.Consumer<Boolean> hook) {
        Http3UpstreamConnection.ending = hook;
    }
}

package org.microproxy.impl;

import java.util.concurrent.TimeUnit;

/** How long a proxy reads the rest of a response that was replaced ({@link ServerConnection#drain}), for tests elsewhere. */
public final class DrainProbe {

    private static final long DEFAULT = ServerConnection.drainNanos;

    private DrainProbe() {}

    /** As long as a slow machine may take, or, with false, as by default. */
    public static void patient(boolean patient) {
        ServerConnection.drainNanos = patient ? TimeUnit.SECONDS.toNanos(20) : DEFAULT;
    }
}

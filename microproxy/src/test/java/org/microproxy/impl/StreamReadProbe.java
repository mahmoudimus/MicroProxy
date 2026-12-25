package org.microproxy.impl;

/** What tests do to the reading of an HTTP/3 stream. */
public final class StreamReadProbe {

    private StreamReadProbe() {}

    /** Runs {@code hook} as an exchange is about to take a request's head; null for none. */
    public static void headTaken(Runnable hook) {
        Http3Connection.headTaken = hook;
    }
}

package org.microproxy.impl;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.microproxy.HttpProxyServer;

/** The waits of throttled reads and writes, for the tests of {@code org.microproxy}. */
public final class RateLimiterProbe {

    private RateLimiterProbe() {}

    /** Ends every wait, those in progress too, once {@code over} counts down; null for whole waits again. */
    public static void endWaits(CountDownLatch over) {
        RateLimiter.sleeper = over == null ? TimeUnit.NANOSECONDS::sleep : nanos -> over.await(nanos, TimeUnit.NANOSECONDS);
    }

    /** Accounts for {@code bytes} written to {@code proxy}'s servers, and waits for none of them: what is written next does. */
    public static void owe(HttpProxyServer proxy, int bytes) {
        try (RateLimiter.Bound now = RateLimiter.bound(System.nanoTime() | 1)) {
            ((DefaultHttpProxyServer) proxy).writeLimiter.acquire(bytes, false);
        } catch (java.io.InterruptedIOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}

package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** What a running proxy's HTTP/3 connections to servers are, for the tests of {@code org.microproxy}. */
public final class Http3Probe {

    private Http3Probe() {}

    /** How many HTTP/3 message writers' locks the calling thread holds (with test hooks on). */
    public static int writerLocksHeld() {
        return Http3MessageWriter.LOCKS_HELD.get()[0];
    }

    /** The wait for a client's STOP_SENDING has seen one; has begun to handle it as a cancel, as a reset is; has done so; or is over. */
    public enum Stop { SEEN, HANDLED, LEFT, DONE }

    /** Told of those, on the thread that is there; with whether another thread waits for its handling. */
    public static void onStop(java.util.function.BiConsumer<Stop, java.util.function.BooleanSupplier> told) {
        Http3StreamReader.stoppingHook = told == null ? null
                : (reader, at) -> told.accept(Stop.valueOf(at.name()), reader::resetAwaited);
    }

    /** Runs {@code hook} as the end of a client's response is about to be sent. */
    public static void onResponseEnding(Runnable hook) {
        Http3MessageWriter.finSending = hook;
    }

    /** Runs {@code hook} once QUIC has a client's response with its FIN, before the thread that wrote it goes on. */
    public static void onResponseSent(Runnable hook) {
        Http3MessageWriter.finSent = hook;
    }

    /** Runs {@code hook} as a frame of a server's response has been read, before anything is made of it. */
    public static void onResponseFrame(Runnable hook) {
        Http3StreamReader.frameRead = hook;
    }

    /** How many of the proxy's HTTP/3 connections to servers take new streams now. */
    public static int usableConnections(HttpProxyServer proxy) {
        Http3Origins origins = ((DefaultHttpProxyServer) proxy).http3Origins;
        return origins == null ? 0 : (int) origins.connections().stream().filter(Http3UpstreamConnection::usable).count();
    }
}

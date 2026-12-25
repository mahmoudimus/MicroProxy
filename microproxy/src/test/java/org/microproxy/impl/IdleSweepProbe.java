package org.microproxy.impl;

/** Test access to the sweeper that closes idle upstream connections the server wrote to. */
public final class IdleSweepProbe {

    private IdleSweepProbe() {}

    /** Turns the periodic look at idle connections on or off; the look before each request stays. */
    public static void enable(boolean on) {
        ServerConnection.IdleSweeper.enabled = on;
    }

    /**
     * Waits until {@code proxy}'s shared pool holds a connection.
     *
     * @return whether its server has sent something on it that nobody has read, asked whoever has leased it meanwhile
     */
    public static java.util.function.BooleanSupplier pooled(org.microproxy.HttpProxyServer proxy) {
        SharedConnectionPool pool = ((DefaultHttpProxyServer) proxy).pool;
        org.microproxy.TestSupport.eventually("a connection is pooled", () -> pool.anyIdle() != null);
        ServerConnection c = pool.anyIdle();
        return c::hasUnsolicitedInput;
    }
}

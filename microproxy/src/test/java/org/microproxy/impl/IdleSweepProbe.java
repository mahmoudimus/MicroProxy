package org.microproxy.impl;

/** Test access to the sweeper that closes idle upstream connections the server wrote to. */
public final class IdleSweepProbe {

    private IdleSweepProbe() {}

    /** Turns the periodic look at idle connections on or off; the look before each request stays. */
    public static void enable(boolean on) {
        ServerConnection.IdleSweeper.enabled = on;
    }
}

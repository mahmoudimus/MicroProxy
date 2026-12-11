package org.microproxy.impl;

import java.time.Duration;

/**
 * The reverse-tunnel side of a {@link DefaultHttpProxyServer}: a relay's ({@link
 * org.microproxy.RelayOptions}), which accepts agents' tunnels, or an agent's ({@link
 * org.microproxy.AgentOptions}), which keeps its tunnels to the relays open. The server starts it
 * once its listeners are bound, and stops it when it drains or stops.
 */
interface TunnelService {

    /**
     * Starts: a relay binds its tunnel port, if it has one, and accepts upgrades; an agent starts
     * dialing its relays. Called once, after the server's listeners are bound; when it throws, the
     * server is stopped at once ({@link #stop} with zero) and the exception reaches the caller of
     * {@code start}.
     */
    void start();

    /**
     * Stops taking new work: a relay accepts no new tunnels, an agent sends GOAWAY on its tunnels
     * and opens no new ones. What is in flight may carry on for up to {@code drain}, after which
     * every tunnel is closed; {@link Duration#ZERO} closes them at once. Returns without waiting
     * for the drain.
     *
     * <p>Called when the server begins a drain (with the drain time), when it stops gracefully
     * (with the drain time, then with zero once its connections have finished), and when it
     * aborts or a drain ends (with zero). Later calls may shorten the drain but never lengthen it;
     * calls after the tunnels are closed do nothing, and so does a call after a {@link #start}
     * that failed or never came.
     *
     * @param drain how long what is in flight may carry on, zero or more
     */
    void stop(Duration drain);
}

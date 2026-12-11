package org.microproxy.impl;

import java.time.Duration;

/**
 * The reverse-tunnel side of a {@link DefaultHttpProxyServer}: a relay's ({@link
 * org.microproxy.RelayOptions}), which accepts agents' tunnels, or an agent's ({@link
 * org.microproxy.AgentOptions}), which keeps its tunnels to the relays open. The server starts it
 * once its listeners are bound, and stops it when it drains or stops.
 *
 * <p>The server never calls a service concurrently: its calls come from different threads (the one
 * that starts the server, an admin request, the drain's thread, a shutdown hook), but one at a
 * time, each after the previous one has returned, so an implementation sees each call's effects in
 * the next without locking of its own. It must still be safe with its own threads (tunnels, timers)
 * running meanwhile.
 */
interface TunnelService {

    /**
     * Starts: a relay binds its tunnel port, if it has one, and accepts upgrades; an agent starts
     * dialing its relays. Called at most once, after the server's listeners are bound and before
     * the server turns {@link org.microproxy.ServerState#LIVE LIVE} and its TCP listener accepts
     * connections, so a relay is ready only once its tunnel port is. When it throws, the server is
     * stopped at once ({@link #stop} with zero) and the exception reaches the caller of {@code
     * start}.
     */
    void start();

    /**
     * Stops accepting new tunnels and leaves the open ones alone, as the server's {@link
     * DefaultHttpProxyServer#stopListeners stopListeners} (the admin's non-graceful {@code
     * /drain_listeners}) does with connections: a relay closes its tunnel port, if it has one,
     * and refuses upgrades; an agent opens no new tunnels, not even to replace one that closes.
     * The open tunnels carry on until {@link #stop}. Calls after the first, and calls after a
     * {@link #start} that failed or never came, do nothing.
     */
    void stopAccepting();

    /**
     * Stops taking new work: a relay accepts no new tunnels, an agent sends GOAWAY on its tunnels
     * and opens no new ones. What is in flight may carry on for up to {@code drain}, after which
     * every tunnel is closed; {@link Duration#ZERO} closes them at once. Returns without waiting
     * for the drain.
     *
     * <p>Called when the server begins a drain (with the drain time), when it stops gracefully
     * (with the drain time, then with zero once its connections have finished), and when it
     * aborts or a drain ends (with zero); these may come in any order. The tunnels close at the
     * earliest of the deadlines the calls so far have set (each call's time plus its {@code
     * drain}): a later call may shorten the drain but never lengthen it. Calls after the tunnels
     * are closed do nothing, and so does a call after a {@link #start} that failed or never came.
     *
     * @param drain how long what is in flight may carry on, zero or more
     */
    void stop(Duration drain);
}

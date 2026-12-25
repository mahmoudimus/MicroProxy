package org.microproxy;

import java.net.InetSocketAddress;
import java.time.Duration;

/** A running proxy. Obtain one from {@link MicroProxy#bootstrap()}. */
public interface HttpProxyServer extends AutoCloseable {

    /** {@return the maximum time a connection may remain idle} */
    Duration getIdleConnectionTimeout();

    /**
     * Sets the maximum time a connection may remain idle.
     *
     * @param idleConnectionTimeout the maximum time a connection may remain idle
     * @throws IllegalArgumentException for a relay ({@link HttpProxyServerBootstrap#withRelay}),
     *     if the timeout is positive and not above its {@link RelayOptions#keepaliveInterval()}
     */
    void setIdleConnectionTimeout(Duration idleConnectionTimeout);

    /** {@return connect timeout for outbound connections in milliseconds (0 = system default)} */
    int getConnectTimeout();

    /**
     * Sets the timeout for outbound connection attempts.
     *
     * @param connectTimeoutMs the outbound connect timeout in milliseconds; zero uses the system default
     */
    void setConnectTimeout(int connectTimeoutMs);

    /**
     * Returns a bootstrap preconfigured like this server, listening on the next port (or an
     * ephemeral port if this one is ephemeral). An admin or stats listener on a fixed port is not
     * cloned, and a relay's fixed {@linkplain RelayOptions#tunnelPort() tunnel port} becomes any
     * free one: those ports are this server's.
     *
     * @return a bootstrap with this server's settings and the next listening port
     */
    HttpProxyServerBootstrap clone();

    /**
     * Stops accepting connections and gracefully closes existing ones: idle connections close now,
     * HTTP/2 and HTTP/3 ones are sent GOAWAY, and exchanges in progress get up to the {@linkplain
     * #getDrainTime() drain time} to finish before every connection is closed. The state is then
     * {@link ServerState#STOPPED}.
     *
     * <p>Once they are closed, waits up to five seconds for the threads of the client connections and
     * of the HTTP/2 connections to servers and chained proxies to end, and so for the filters,
     * trackers and {@link ChainedProxy#disconnected()} they call. A hook called by a thread of an
     * HTTP/2 connection to a server or chained proxy may stop the proxy: that thread is not waited for.
     *
     * <p>If the calling thread is interrupted, the waits end, but everything is closed all the same,
     * and the thread's interrupt status is set as this returns.
     *
     * <p>If the proxy is being stopped already, waits for that to end, for up to the rest of its
     * drain time and fifteen seconds. On a thread that is running a hook of the proxy's (a filter's
     * or tracker's method, say) or closing a resource given to {@link #closeOnStop}, the call returns
     * at once instead, as the stop may be waiting for that thread. For the same reason, a hook or
     * such a resource must not wait for another thread that stops the proxy.
     *
     * <p>A hook that is the first to stop the proxy during a request waits for that request too, which
     * cannot end meanwhile: until the drain time is over, and five seconds more.
     */
    void stop();

    /**
     * Stops without letting exchanges in progress finish: closes every connection now. Then waits
     * for their threads as {@link #stop} does, up to five seconds. If a {@link #stop} is letting
     * exchanges finish, this ends that, and waits up to fifteen seconds for the stop to end, but not
     * on a thread that is running a hook of the proxy's or closing one of its resources.
     */
    void abort();

    /**
     * Changes settings of the running proxy: all of them, or if one cannot change or is not valid, none.
     *
     * <p>These settings can change: the login ({@link HttpProxyServerBootstrap#withProxyAuthenticator}), the
     * destination policy, the chained proxies, reverse routes and their clusters, JWT providers, circuit breakers, the retry policy,
     * the protocol policies and the limits on request heads, the idle and connect timeouts, throttling, the path rules,
     * protected and stripped headers, what servers are told of the client, {@code TRACE}, the trusted proxies and their header, and how a reload asks about
     * logins. Any other needs a restart: a reload that changes one is refused, naming it. So are the first routes of a
     * proxy that has none, or taking away all of them, and another login for a cache that keeps one user's pages.
     *
     * <p>A request goes by the settings there were when it began, and none is lost. A server that is new in a cluster is
     * looked up and checked before it is used, for up to ten seconds; one that left serves the requests it has. A cluster
     * by DNS that would have no members is refused.
     *
     * <p>What is open and not allowed any more ends. A {@link ProxyAuthenticator} that replaces another is asked
     * about the clients that one let in, with the {@code Proxy-Authorization} they presented: once for each
     * credential and client address, {@linkplain HttpProxyServerBootstrap#withReloadMaxLoginChecks so many} at a time,
     * and for {@linkplain HttpProxyServerBootstrap#withReloadLoginTimeout so long} in all; what belongs to a login it
     * has not confirmed by then ends too. A reload that begins during another waits for it. Its request is a {@code CONNECT} for {@code 0.0.0.0:0} with that header and
     * no other, so an authenticator that looks at anything else, or accepts a credential only once, refuses
     * it, and what that client has open ends. One that is {@linkplain Object#equals equal} to the authenticator in
     * use is not another: nobody is asked.
     *
     * @param change makes the change on a bootstrap with this server's settings; it may be called while requests are
     *     served
     * @return what the reload did
     * @throws IllegalArgumentException or IllegalStateException if the proxy would not start with these settings, or
     *     one of them changes only with a restart: nothing has changed then
     */
    default Reloaded reload(java.util.function.Consumer<HttpProxyServerBootstrap> change) {
        throw new UnsupportedOperationException(getClass().getName() + " cannot change its settings while it runs");
    }

    /**
     * What a {@link #reload} did.
     *
     * @param version the number of the settings in use: 1 for those the proxy started with
     * @param weaker each protection that the new settings take away and the ones before did not, or not in the same way,
     *     in a sentence that begins with the setting's name; also logged, as at the start
     * @param ended how many requests, tunnels and flows were ended, as the new settings do not allow them
     * @param unjudged how many of those were ended since the new {@link ProxyAuthenticator} did not confirm their
     *     login in time
     * @param notEnded what should have ended and could not be closed
     * @param unhealthy the new or changed clusters that are in use though none of their members passed the first health
     *     check, each in a sentence, with why: a port may be mistyped, or the check be wrong
     */
    record Reloaded(long version, java.util.List<String> weaker, int ended, int unjudged, java.util.List<String> notEnded,
            java.util.List<String> unhealthy) {
        /** Copies the lists. */
        public Reloaded {
            weaker = java.util.List.copyOf(weaker);
            notEnded = java.util.List.copyOf(notEnded);
            unhealthy = java.util.List.copyOf(unhealthy);
        }
    }

    /** {@return where the proxy is in its life: {@link ServerState#LIVE} once started, until it drains or stops} */
    default ServerState state() {
        return ServerState.LIVE;
    }

    /**
     * Drains the proxy, as Envoy's graceful listener drain does, and returns when the drain is
     * over. The state turns {@link ServerState#DRAINING} (so the admin {@code /ready} fails), the
     * listeners keep accepting, and new requests are told to go elsewhere as the {@linkplain
     * HttpProxyServerBootstrap#withDrainStrategy drain strategy} says: an HTTP/1 response gets
     * {@code Connection: close}, an HTTP/2 or HTTP/3 connection is sent GOAWAY. Exchanges in
     * progress get until {@code drainTime} is over; then the listeners close, and so does every
     * connection still open. The proxy stays {@code DRAINING} until {@link #stop()}.
     *
     * @param drainTime how long the drain lasts
     * @throws UnsupportedOperationException if this server cannot drain
     */
    default void drain(Duration drainTime) {
        throw new UnsupportedOperationException(getClass().getName() + " does not drain");
    }

    /**
     * Stops accepting new connections now, as Envoy's non-graceful {@code /drain_listeners} does:
     * the TCP listener closes and the UDP ones (HTTP/3, transparent QUIC) refuse new QUIC
     * connections; open connections are left alone. The state turns {@link ServerState#DRAINING}.
     * A relay ({@link HttpProxyServerBootstrap#withRelay}) accepts no new tunnels, and an agent
     * ({@link HttpProxyServerBootstrap#withAgent}) opens none; their open tunnels are left alone.
     *
     * @throws UnsupportedOperationException if this server cannot
     */
    default void stopListeners() {
        throw new UnsupportedOperationException(getClass().getName() + " does not stop its listeners");
    }

    /** {@return how long {@link #stop()} lets exchanges in progress finish (see {@link HttpProxyServerBootstrap#withDrainTime})} */
    default Duration getDrainTime() {
        return Duration.ofSeconds(10);
    }

    /**
     * Fails or restores the proxy's health check, as Envoy's admin {@code /healthcheck/fail} and
     * {@code /healthcheck/ok} do. While it fails, the admin {@code /ready} answers 503, the
     * {@linkplain HttpProxyServerBootstrap#withHealthCheckPath health-check path} answers 503, and
     * every new request drains its connection, as when draining with {@link DrainStrategy#IMMEDIATE}.
     *
     * @param failed whether the health check fails
     * @throws UnsupportedOperationException if this server has no health check
     */
    default void setHealthCheckFailed(boolean failed) {
        throw new UnsupportedOperationException(getClass().getName() + " has no health check");
    }

    /** {@return whether the health check has been failed with {@link #setHealthCheckFailed}} */
    default boolean isHealthCheckFailed() {
        return false;
    }

    /**
     * The admin listener's address ({@link HttpProxyServerBootstrap#withAdmin}), with the port it
     * bound.
     *
     * @return the address, or {@code null} without an admin listener
     */
    default InetSocketAddress getAdminAddress() {
        return null;
    }

    /**
     * The stats listener's address ({@link HttpProxyServerBootstrap#withStatsListener}), with the
     * port it bound.
     *
     * @return the address, or {@code null} without a stats listener
     */
    default InetSocketAddress getStatsListenerAddress() {
        return null;
    }

    /**
     * Closes {@code resource} when the server stops, after its connections have finished (or been
     * closed): for things that outlive single requests, such as a WARC recorder. Resources close
     * in the reverse order they were added.
     *
     * @param resource the resource to close when the server stops
     */
    void closeOnStop(AutoCloseable resource);

    /** {@return the bound proxy listener address} */
    InetSocketAddress getListenAddress();

    /**
     * The {@link ProtocolPolicy} the server applies to the exchanges of clients that speak {@code
     * clientVersion} (HTTP/1.0 and 1.1 alike), every field resolved: the protocol's own policy over
     * the one for all protocols over the protocol's defaults (see {@link ProtocolPolicy}). A
     * request's filters may still decide some fields for that request alone.
     *
     * @param clientVersion the protocol the client speaks to the proxy
     * @return the effective policy, every field set
     */
    default ProtocolPolicy getProtocolPolicy(org.microproxy.http.HttpVersion clientVersion) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policies");
    }

    /**
     * The UDP address of the transparent QUIC listener ({@link
     * HttpProxyServerBootstrap#withTransparentQuicPort}), with the port it bound.
     *
     * @return the address, or {@code null} without the listener
     */
    default InetSocketAddress getTransparentQuicAddress() {
        return null;
    }

    /**
     * Changes global bandwidth limits for server traffic; 0 means unlimited.
     *
     * @param readThrottleBytesPerSecond the inbound bandwidth limit in bytes per second, or zero for unlimited
     * @param writeThrottleBytesPerSecond the outbound bandwidth limit in bytes per second, or zero for unlimited
     */
    void setThrottle(long readThrottleBytesPerSecond, long writeThrottleBytesPerSecond);

    /** {@return statistics of the shared server connection pool, or {@code null} if it is disabled} */
    default PoolMetrics getServerConnectionPoolMetrics() {
        return null;
    }

    /**
     * The proxy's metrics, as {@link HttpProxyServerBootstrap#withStats} or {@link
     * HttpProxyServerBootstrap#withMetrics} configured them.
     *
     * @return the registry, {@link org.microproxy.stats.StatsRegistry#NOOP} without metrics
     */
    default org.microproxy.stats.StatsRegistry getStats() {
        return org.microproxy.stats.StatsRegistry.NOOP;
    }

    @Override
    default void close() {
        stop();
    }
}

package org.microproxy.stats;

/**
 * Something with stats of its own, such as a filter ({@link
 * org.microproxy.extras.ConcurrencyLimiter}), that a proxy with metrics registers for it. A proxy
 * registers every {@link org.microproxy.HttpFiltersSource} given to it that implements this
 * interface, inside {@link org.microproxy.HttpFiltersChain}s too, once at start, each under a
 * prefix no other source has: the first one with a given {@link #statsPrefix()} under that
 * prefix, later ones under it with {@code _2}, {@code _3} and so on appended, the first such name
 * still free, in the chain's order.
 *
 * <p>A proxy with metrics refuses to start ({@link IllegalArgumentException}) when a source's
 * prefix is null, is not letters, digits and {@code _} in parts separated by dots, or starts with
 * a family of the proxy's own stats: {@code cache}, {@code cluster}, {@code connection_pool},
 * {@code hooks}, {@code http}, {@code http2}, {@code http3}, {@code listener}, {@code
 * listener_manager}, {@code masque}, {@code proxy_proto}, {@code quic}, {@code quic_transparent},
 * {@code script}, {@code server}, {@code socks}, {@code tls_inspector}, {@code tunnel}
 * or {@code websocket}.
 */
public interface StatsSource {

    /**
     * Registers this source's stats with {@code registry}, each named {@code <prefix>.<name>}.
     * Gauges and counters read from the source when the metrics are shown keep the cost off the
     * request path.
     *
     * @param registry the registry to add the stats to
     * @param prefix the names' prefix: {@link #statsPrefix()}, or it with {@code _2}, {@code _3}
     *     and so on appended when other sources registered under it first
     */
    void registerStats(StatsRegistry registry, String prefix);

    /**
     * The prefix this source's stats are registered under, such as {@code concurrency_limit}.
     *
     * @return the prefix, without a trailing dot: letters, digits and {@code _}, in parts
     *     separated by dots, outside the proxy's own families of stats
     */
    String statsPrefix();
}

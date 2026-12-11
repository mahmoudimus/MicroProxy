package org.microproxy.stats;

/**
 * Something with stats of its own, such as a filter ({@link
 * org.microproxy.extras.ConcurrencyLimiter}), that a proxy with metrics registers for it. A proxy
 * registers every {@link org.microproxy.HttpFiltersSource} given to it that implements this
 * interface, inside {@link org.microproxy.HttpFiltersChain}s too, once at start: the first one
 * with a given {@link #statsPrefix()} under that prefix, later ones with the same prefix under
 * {@code <prefix>_2}, {@code <prefix>_3} and so on, in the chain's order.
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
     * @return the prefix, without a trailing dot
     */
    String statsPrefix();
}

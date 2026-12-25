package org.microproxy.cache;

import java.util.List;

/**
 * Where {@link HttpCache} keeps responses. Implementations must be safe for concurrent use; {@link
 * MemoryCacheStore} and {@link DiskCacheStore} are provided.
 */
public interface CacheStore {

    /**
     * The most variants of one URL that the provided stores keep: clients choose the values of the
     * fields a response varies on, and a lookup reads every variant.
     */
    int MAX_VARIANTS = 16;

    /**
     * The stored variants for {@code key} (a URL), most recently stored first; empty if none.
     *
     * @param key the URL whose variants to retrieve
     * @return the stored variants for {@code key} (a URL), most recently stored first; empty if none
     */
    List<CachedResponse> get(String key);

    /**
     * Stores {@code response}, replacing the variant of its key with the same {@code vary} values.
     *
     * @param response the response being handled
     */
    void put(CachedResponse response);

    /**
     * Stores {@code response} as {@link #put(CachedResponse)} does, unless there is a variant with the same
     * {@code vary} values now that is not one of {@code known}, the {@linkplain CachedResponse#id ids} of
     * those there as its request was sent: that one came meanwhile, and may be newer. The provided
     * stores do it in one step; the default, for others, does not.
     *
     * @param response the response
     * @param known the ids of the variants that may be replaced
     * @return whether it was stored
     */
    default boolean put(CachedResponse response, java.util.Set<Long> known) {
        for (CachedResponse r : get(response.key())) {
            if (r.vary().equals(response.vary()) && !known.contains(r.id())) return false;
        }
        put(response);
        return true;
    }

    /**
     * Puts {@code updated} in the place of {@code old}, one that {@link #get} returned, or with null
     * removes that one: a server was asked whether it still holds, and said so, or that it may not be
     * kept. Does nothing if {@code old} is not stored any more, removed or replaced meanwhile. If {@code
     * updated} is another variant than {@code old}, as the server's {@code Vary} is another now, one that
     * came there meanwhile stays, and {@code old} goes. The provided stores do it in one step; the
     * default, for others, does not.
     *
     * @param old the stored response that was revalidated
     * @param updated what it is now, or null to remove it
     * @param known the {@linkplain CachedResponse#id ids} of the variants that may be replaced
     * @return whether {@code old} was still stored
     */
    default boolean replace(CachedResponse old, CachedResponse updated, java.util.Set<Long> known) {
        List<CachedResponse> variants = get(old.key());
        if (variants.stream().noneMatch(r -> r.id() == old.id())) return false;
        remove(old.key());
        for (CachedResponse r : variants.reversed()) {
            if (r.id() != old.id()) put(r);
        }
        if (updated != null) put(updated, known);
        return true;
    }

    /**
     * {@code response}, which {@link #get} returned, was given to a client. The provided stores drop the
     * variants of a URL that were not used for the longest time first. Does nothing by default.
     *
     * @param response the variant used
     */
    default void used(CachedResponse response) {}

    /**
     * Removes every variant stored for {@code key}.
     *
     * @param key the URL whose variants to remove
     */
    void remove(String key);

    /** {@return the total {@link CachedResponse#weight()} of what is stored} */
    long size();

    /** {@return the number of stored responses (variants)} */
    int count();
}

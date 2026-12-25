package org.microproxy.impl;

import java.util.function.Predicate;
import org.microproxy.http.HttpHeaders;

/**
 * Which of a request's headers the proxy, a filter or a script removed, replaced or added since the request came: the
 * client's trailers of these names do not go to the server. The headers note it themselves, whoever changes them. This
 * is the proxy's way to ask, so that it is no part of the API of {@link HttpHeaders}.
 *
 * <p>A name counts that was given to {@code remove}, {@code set} or {@code add}, whether there was such a header or not,
 * as the client may have sent it in the trailers only. Of {@code removeIf} the names count that it removed, and those that
 * its predicate matches when it is asked again, about a trailer: one that throws then matches. After {@code clear} every name counts, and after a {@code set} of all
 * fields anew those whose values that changed. A copy of the headers notes nothing.
 */
public final class HeaderChanges {

    /** What {@link HttpHeaders} lets the proxy do. */
    public interface Access {
        /** Notes from now on what is changed in {@code headers}; the names that match {@code always} count in any case. */
        void track(HttpHeaders headers, Predicate<String> always);

        /** Whether the header {@code name}, in any case, was changed since. */
        boolean isChanged(HttpHeaders headers, String name);
    }

    private static volatile Access access;

    private HeaderChanges() {}

    /** For {@link HttpHeaders} alone, as its class is initialized: before there are any to ask about. */
    public static void accessBy(Access theirs) {
        access = theirs;
    }

    /** @param always a rule of the proxy's own, which answers the same for a name whenever it is asked */
    static void track(HttpHeaders headers, Predicate<String> always) {
        access.track(headers, always);
    }

    /** Takes out of {@code trailers} what was changed in {@code head} until now. */
    public static void apply(HttpHeaders head, HttpHeaders trailers) {
        trailers.removeIf(name -> access.isChanged(head, name));
    }

    static boolean isChanged(HttpHeaders headers, String name) {
        return access.isChanged(headers, name);
    }
}

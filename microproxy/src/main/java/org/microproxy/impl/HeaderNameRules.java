package org.microproxy.impl;

import org.microproxy.HeadersWithUnderscoresAction;
import org.microproxy.http.HttpHeaders;

/**
 * The rules on the names of a client's request headers that a {@link
 * org.microproxy.ProtocolPolicy} sets: {@link HeadersWithUnderscoresAction}, Envoy's {@code
 * headers_with_underscores_action}. {@link ClientConnection} applies them once to each request,
 * whatever its protocol, before the trackers, the authenticator and the filters see it.
 *
 * <p>HTTP/2 and HTTP/3 pseudo-headers never reach the request's {@link HttpHeaders} (they become
 * its method, target and {@code Host}), so they are never affected. Request trailers are not
 * checked.
 */
final class HeaderNameRules {

    /** The response code details of a request refused for an underscore in a header name, as Envoy's. */
    static final String UNEXPECTED_UNDERSCORE = "unexpected_underscore";

    private HeaderNameRules() {}

    /**
     * Applies {@code action} to {@code headers}: with {@link HeadersWithUnderscoresAction#DROP_HEADER}
     * every field whose name contains an underscore is removed (each counted in {@code
     * downstream_rq_headers_with_underscores_dropped}); with {@link
     * HeadersWithUnderscoresAction#REJECT_REQUEST} a request with one is refused (counted in {@code
     * downstream_rq_headers_with_underscores_rejected}), its headers left as they are.
     *
     * @param action the policy's action
     * @param headers a request's headers, changed in place
     * @param stats where the drops and refusals are counted
     * @return false if the request must be answered {@code 400}, else true
     */
    static boolean admit(HeadersWithUnderscoresAction action, HttpHeaders headers, ProxyStats.HttpStats stats) {
        if (action == HeadersWithUnderscoresAction.ALLOW) return true;
        int underscored = 0;
        for (int i = 0, n = headers.size(); i < n; i++) {
            if (hasUnderscore(headers.nameAt(i))) underscored++;
        }
        if (underscored == 0) return true;
        if (action == HeadersWithUnderscoresAction.REJECT_REQUEST) {
            stats.rqHeadersWithUnderscoresRejected.inc();
            return false;
        }
        headers.removeIf(HeaderNameRules::hasUnderscore);
        stats.rqHeadersWithUnderscoresDropped.add(underscored);
        return true;
    }

    private static boolean hasUnderscore(String name) {
        return name.indexOf('_') >= 0;
    }
}

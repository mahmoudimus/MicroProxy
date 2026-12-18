package org.microproxy;

import java.util.Queue;
import org.microproxy.http.HttpRequest;

/** Chooses upstream proxies for each request. */
@FunctionalInterface
public interface ChainedProxyManager {

    /**
     * Adds the proxies to try, in order, to {@code chainedProxies}. Leave the queue empty to
     * reject the request with {@code 502}, or add {@link
     * ChainedProxyAdapter#FALLBACK_TO_DIRECT_CONNECTION} to connect directly.
     *
     * <p>The manager is asked once per routing attempt (a retry asks again, as does a failover from
     * an HTTP/2 chained proxy that left the request's streams unprocessed), also for a request
     * that could reuse a connection at hand: a kept-alive client connection's, an HTTP/2 client's,
     * an intercepted session's. A request sent again on a new connection because the one it went
     * on turned out stale, or because a coalesced HTTP/2 connection answered {@code 421}, is still
     * in its attempt: it goes the way that attempt's answer gave, without asking again. A request
     * takes a connection at hand only if the proxies added include its proxy: the same type,
     * address, TLS, credentials and local address, and for an HTTP/2 proxy over TLS the same
     * {@code SSLContext} instance. A manager that adds a different proxy
     * each time (round-robin, say) so closes the kept connection on every request, and an HTTP/2
     * proxy over TLS keeps its connection only while the manager gives it a stable {@code
     * SSLContext}; the shared connection pool tells its connections apart the same way, so one
     * given a new {@code SSLContext} at each call never leases a pooled connection. A request
     * inside an intercepted TLS session is passed as a copy, its method, path and fields kept, with
     * its target made absolute to the session's ({@code https://host:port/path}) and its {@code
     * Host} set to that authority: the client's {@code Host} does not choose the route. A request
     * in absolute form inside a session (a proxy request), or one in a session left unintercepted
     * as plain HTTP, is passed as a {@code CONNECT} to its target's host and port instead. With
     * outlier detection, the manager may also be asked about an ejected endpoint, besides the
     * attempt's own question, to see whether any of its routes is still in service. An origin that
     * authenticates the connection rather than each request (NTLM, Negotiate) inside an intercepted
     * session needs a manager that gives the session's requests the same route: a changed answer
     * closes the connection between the legs of the handshake.
     *
     * @param httpRequest the request head
     * @param chainedProxies the queue to populate with proxies to try, in order
     * @param clientDetails the client address and authentication details
     */
    void lookupChainedProxies(
            HttpRequest httpRequest, Queue<ChainedProxy> chainedProxies, ClientDetails clientDetails);
}

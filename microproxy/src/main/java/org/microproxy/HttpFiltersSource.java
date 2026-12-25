package org.microproxy;

import org.microproxy.http.HttpRequest;

/** Creates the {@link HttpFilters} for each request. */
public interface HttpFiltersSource {

    /**
     * Returns the filters for a request, or {@code null} to proxy it unfiltered.
     *
     * @param originalRequest a copy of the request as received from the client
     * @param flowContext the client connection the request arrived on
     *
     * @return the per-request filters, or {@code null} to leave the request unfiltered
     */
    HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext);

    /**
     * When positive, request bodies are buffered (up to this many bytes) and filters receive a
     * single {@link org.microproxy.http.FullHttpRequest}. Larger requests get {@code 413}.
     *
     * @return the maximum request buffer size in bytes, or zero for streaming
     */
    default int getMaximumRequestBufferSizeInBytes() {
        return 0;
    }

    /**
     * When positive, response bodies are buffered (up to this many bytes) and filters receive a
     * single {@link org.microproxy.http.FullHttpResponse}. Larger responses get {@code 502}.
     *
     * @return the maximum response buffer size in bytes, or zero for streaming
     */
    default int getMaximumResponseBufferSizeInBytes() {
        return 0;
    }

    /**
     * Told once a {@linkplain HttpProxyServer#reload reload} has changed who may log in, or where clients may go. What
     * this keeps for a user whose login is not the one it was is to be forgotten, as somebody else may have that name
     * now, and so is what was decided by the settings before. Requests that began before may still be going on: what
     * they bring is not to be kept either. Does nothing by default.
     *
     * <p>It is called once for each such reload, for all users together, on the thread of the reload, while requests
     * are served: what it touches is to be safe for that. It must not block: the reload, and the end of what is not
     * allowed any more, wait for it. A failure is logged, and named in the reload's result.
     *
     * @param sameLogin whether the user of that name logs in as before, or has the name from elsewhere, a filter say, as before; for an authenticator that does not say who its
     *     users are ({@link org.microproxy.extras.BasicCredentials} do), and that is another now, that is nobody
     */
    default void reloaded(java.util.function.Predicate<String> sameLogin) {}
}

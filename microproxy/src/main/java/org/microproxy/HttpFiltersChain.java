package org.microproxy;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.http.WebSocketMessage;
import org.microproxy.impl.ProxyUtils;

/**
 * Runs several filters sources as one, in order. For each request every source may contribute
 * filters, and they form a pipeline:
 *
 * <ul>
 *   <li>Request hooks run first to last; the first short-circuit response wins and later filters
 *       do not see the request. {@code proxyToServerFailure} works the same way: the first
 *       response wins. When one gives the request an absolute URI of another server, later filters
 *       see that server's {@code Host} in {@code clientToProxyRequest}, unless it wrote another
 *       {@code Host} itself. (Writing the same one again counts as writing none, and a chain that a
 *       filter runs inside itself shows its own members only.)
 *   <li>Response hooks ({@code serverToProxyResponse}, {@code proxyToClientResponse}), {@code
 *       filterWebSocketFrame} and {@code filterWebSocketMessage} also run first to last, each
 *       receiving the previous one's result; {@code null} aborts (or drops the frame or message).
 *       With {@code filterWebSocketMessages}, every message one filter returns goes through the
 *       next, in the direction it now travels.
 *   <li>Buffer sizes are the largest any filter asks for; the connect and TLS handshake
 *       timeouts are the shortest; the retry backoff is the first filter's that names one.
 *   <li>Interception needs every filter's consent (both {@code proxyToServerAllowMitm} hooks), while {@code
 *       proxyToServerAllowOfflineMitm} needs any one filter's.
 *   <li>The first filter that names a TLS identity ({@code proxyToServerTlsIdentity}) sets it.
 *   <li>Per-exchange destination allowances ({@code destinationAllowance}) are combined (their union).
 *   <li>Notifications go to every filter; {@code exchangeEnded} reaches every filter even when
 *       one of them throws.
 * </ul>
 *
 * <p>So a cache placed last stores responses after earlier filters have rewritten them, and
 * earlier filters see requests before the cache can answer them.
 */
public final class HttpFiltersChain implements HttpFiltersSource {

    private final List<HttpFiltersSource> sources;

    private HttpFiltersChain(List<HttpFiltersSource> sources) {
        this.sources = sources;
    }

    /**
     * Chains {@code sources}, flattening nested chains.
     *
     * @param sources the filter sources, in execution order
     * @return the combined filter source
     */
    public static HttpFiltersSource of(HttpFiltersSource... sources) {
        List<HttpFiltersSource> flat = new ArrayList<>();
        for (HttpFiltersSource source : sources) {
            if (source instanceof HttpFiltersChain chain) {
                flat.addAll(chain.sources);
            } else if (source != null && source.getClass() != HttpFiltersSourceAdapter.class) {
                flat.add(source);
            }
        }
        if (flat.isEmpty()) return new HttpFiltersSourceAdapter();
        if (flat.size() == 1) return flat.getFirst();
        return new HttpFiltersChain(List.copyOf(flat));
    }

    /** {@return the chained sources, in order} */
    public List<HttpFiltersSource> sources() {
        return sources;
    }

    @Override
    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
        List<HttpFilters> filters = new ArrayList<>(sources.size());
        for (HttpFiltersSource source : sources) {
            HttpFilters f = source.filterRequest(originalRequest, flowContext);
            // Binds built filters returned from another source to this exchange, as the proxy does.
            if (f instanceof HttpFiltersBuilder.Built built) f = built.filterRequest(originalRequest, flowContext);
            if (f != null) filters.add(f);
        }
        return switch (filters.size()) {
            case 0 -> null;
            case 1 -> filters.getFirst();
            default -> new Chained(List.copyOf(filters));
        };
    }

    /** Tells every source; the first failure is thrown once all have been told. */
    @Override
    public void reloaded(java.util.function.Predicate<String> sameLogin) {
        RuntimeException failed = null;
        for (HttpFiltersSource source : sources) {
            try {
                source.reloaded(sameLogin);
            } catch (RuntimeException e) {
                if (failed == null) failed = e;
            }
        }
        if (failed != null) throw failed;
    }

    @Override
    public int getMaximumRequestBufferSizeInBytes() {
        return sources.stream().mapToInt(HttpFiltersSource::getMaximumRequestBufferSizeInBytes).max().orElse(0);
    }

    @Override
    public int getMaximumResponseBufferSizeInBytes() {
        return sources.stream().mapToInt(HttpFiltersSource::getMaximumResponseBufferSizeInBytes).max().orElse(0);
    }

    /** The filters of several sources for one request. */
    public static final class Chained implements HttpFilters {
        private final List<HttpFilters> members;
        /** The members that asked to buffer the response: only they may refuse one too large. */
        private List<HttpFilters> buffering = List.of();

        /** The members, with those of a chain among them in its place: for the request's head, and the {@code Host} they see. */
        private final List<HttpFilters> flat;

        Chained(List<HttpFilters> members) {
            this.members = members;
            this.flat = members.stream().flatMap(f -> f instanceof Chained c ? c.flat.stream() : Stream.of(f)).toList();
        }

        /** {@return the member filters, in order} */
        public List<HttpFilters> members() {
            return members;
        }

        @Override
        public int requestBufferSizeInBytes(HttpRequest request) {
            int max = 0;
            for (HttpFilters f : members) max = Math.max(max, f.requestBufferSizeInBytes(request));
            return max;
        }

        @Override
        public HttpResponse clientToProxyRequest(HttpObject httpObject) {
            if (httpObject instanceof HttpRequest request && !HttpMethod.CONNECT.equals(request.method())) {
                return clientToProxyHead(request);
            }
            for (HttpFilters f : members) {
                HttpResponse r = f.clientToProxyRequest(httpObject);
                if (r != null) return r;
            }
            return null;
        }

        /**
         * The request's head: when a member sends it to another server by its URI, the later ones see
         * that server's {@code Host}, so that none judges it by a server it does not go to. After
         * them the {@code Host} is again what the client or a member wrote: what goes on from here
         * is up to the proxy.
         */
        private HttpResponse clientToProxyHead(HttpRequest request) {
            HttpHeaders headers = request.headers();
            String uri = request.uri();
            // (All of them: a member may have added one.)
            List<String> written = headers.getAll(HttpHeaderNames.HOST);
            List<String> shown = written;
            try {
                for (HttpFilters f : flat) {
                    HttpResponse r = f.clientToProxyRequest(request);
                    if (r != null) return r;
                    List<String> now = headers.getAll(HttpHeaderNames.HOST);
                    if (!now.equals(shown)) {
                        // The member's own choice, for the members after it.
                        shown = written = now;
                    } else if (!uri.equals(request.uri())) {
                        String host = written.isEmpty() ? null : written.getFirst();
                        String its = ProxyUtils.hostAfterFilter(request.uri(), host);
                        shown = Objects.equals(its, host) ? written : List.of(its);
                        hosts(headers, shown);
                    }
                    uri = request.uri();
                }
                return null;
            } finally {
                // (Unless the last member that ran wrote one.)
                if (headers.getAll(HttpHeaderNames.HOST).equals(shown)) hosts(headers, written);
            }
        }

        private static void hosts(HttpHeaders headers, List<String> hosts) {
            if (headers.getAll(HttpHeaderNames.HOST).equals(hosts)) return;
            // (One stays where it was among the fields.)
            if (hosts.size() == 1) headers.set(HttpHeaderNames.HOST, hosts.getFirst());
            else headers.set(HttpHeaderNames.HOST, hosts);
        }

        @Override
        public HttpResponse proxyToServerRequest(HttpObject httpObject) {
            for (HttpFilters f : members) {
                HttpResponse r = f.proxyToServerRequest(httpObject);
                if (r != null) return r;
            }
            return null;
        }

        @Override
        public void proxyToServerRequestSending() {
            members.forEach(HttpFilters::proxyToServerRequestSending);
        }

        @Override
        public void proxyToServerRequestSent() {
            members.forEach(HttpFilters::proxyToServerRequestSent);
        }

        @Override
        public HttpObject serverToProxyResponse(HttpObject httpObject) {
            HttpObject o = httpObject;
            for (HttpFilters f : members) {
                o = f.serverToProxyResponse(o);
                if (o == null) return null;
            }
            return o;
        }

        @Override
        public int responseBufferSizeInBytes(HttpResponse response) {
            int max = 0;
            List<HttpFilters> asked = List.of();
            for (HttpFilters f : members) {
                int size = f.responseBufferSizeInBytes(response);
                if (size <= 0) continue;
                if (asked.isEmpty()) asked = new ArrayList<>(members.size());
                asked.add(f);
                max = Math.max(max, size);
            }
            buffering = asked;
            return max;
        }

        @Override
        public boolean refusesResponseOverBuffer(HttpResponse response) {
            for (HttpFilters f : buffering) {
                if (f.refusesResponseOverBuffer(response)) return true;
            }
            return false;
        }

        @Override
        public boolean streamsResponseWithoutRoom(HttpResponse response) {
            for (HttpFilters f : buffering) {
                if (!f.streamsResponseWithoutRoom(response)) return false;
            }
            return true;
        }

        @Override
        public void serverToProxyResponseTimedOut() {
            members.forEach(HttpFilters::serverToProxyResponseTimedOut);
        }

        @Override
        public HttpResponse proxyToServerFailure(ProxyFailure failure) {
            for (HttpFilters f : members) {
                HttpResponse r = f.proxyToServerFailure(failure);
                if (r != null) return r;
            }
            return null;
        }

        @Override
        public void serverToProxyResponseReceiving() {
            members.forEach(HttpFilters::serverToProxyResponseReceiving);
        }

        @Override
        public void serverToProxyResponseReceived() {
            members.forEach(HttpFilters::serverToProxyResponseReceived);
        }

        @Override
        public HttpObject proxyToClientResponse(HttpObject httpObject) {
            HttpObject o = httpObject;
            for (HttpFilters f : members) {
                o = f.proxyToClientResponse(o);
                if (o == null) return null;
            }
            return o;
        }

        @Override
        public void proxyToClientResponseSent(HttpResponse response, ResponseSource source) {
            members.forEach(f -> f.proxyToClientResponseSent(response, source));
        }

        @Override
        public void exchangeEnded(boolean completed) {
            RuntimeException failure = null;
            for (HttpFilters f : members) {
                // Every member releases what it holds, even when an earlier one throws.
                try {
                    f.exchangeEnded(completed);
                } catch (RuntimeException e) {
                    if (failure == null) failure = e; else failure.addSuppressed(e);
                }
            }
            if (failure != null) throw failure;
        }

        @Override
        public InetSocketAddress proxyToServerResolutionStarted(String hostAndPort) {
            InetSocketAddress resolved = null;
            for (HttpFilters f : members) {
                InetSocketAddress a = f.proxyToServerResolutionStarted(hostAndPort);
                if (resolved == null) resolved = a;
            }
            return resolved;
        }

        @Override
        public void proxyToServerResolutionFailed(String hostAndPort) {
            members.forEach(f -> f.proxyToServerResolutionFailed(hostAndPort));
        }

        @Override
        public void proxyToServerResolutionSucceeded(String serverHostAndPort, InetSocketAddress resolvedRemoteAddress) {
            members.forEach(f -> f.proxyToServerResolutionSucceeded(serverHostAndPort, resolvedRemoteAddress));
        }

        @Override
        public Duration proxyToServerConnectTimeout() {
            Duration shortest = null;
            for (HttpFilters f : members) {
                Duration d = f.proxyToServerConnectTimeout();
                if (d != null && d.isPositive() && (shortest == null || d.compareTo(shortest) < 0)) shortest = d;
            }
            return shortest;
        }

        @Override
        public Duration proxyToServerTlsHandshakeTimeout() {
            Duration shortest = null;
            for (HttpFilters f : members) {
                Duration d = f.proxyToServerTlsHandshakeTimeout();
                if (d != null && d.isPositive() && (shortest == null || d.compareTo(shortest) < 0)) shortest = d;
            }
            return shortest;
        }

        @Override
        public MitmServerHandshake proxyToServerMitmHandshake() {
            for (HttpFilters f : members) {
                MitmServerHandshake handshake = f.proxyToServerMitmHandshake();
                if (handshake != null) return handshake;
            }
            return null;
        }

        @Override
        public RetryBackoff chainedProxyRetryBackoff() {
            for (HttpFilters f : members) {
                RetryBackoff backoff = f.chainedProxyRetryBackoff();
                if (backoff != null) return backoff;
            }
            return null;
        }

        @Override
        public Duration maxStreamDuration() {
            for (HttpFilters f : members) {
                Duration d = f.maxStreamDuration();
                if (d != null) return d;
            }
            return null;
        }

        @Override
        public Duration streamIdleTimeout() {
            for (HttpFilters f : members) {
                Duration d = f.streamIdleTimeout();
                if (d != null) return d;
            }
            return null;
        }

        @Override
        public RetryPolicy retryPolicy() {
            for (HttpFilters f : members) {
                RetryPolicy policy = f.retryPolicy();
                if (policy != null) return policy;
            }
            return null;
        }

        @Override
        public void proxyToServerConnectionStarted() {
            members.forEach(HttpFilters::proxyToServerConnectionStarted);
        }

        @Override
        public void proxyToServerConnectionSSLHandshakeStarted() {
            members.forEach(HttpFilters::proxyToServerConnectionSSLHandshakeStarted);
        }

        @Override
        public void proxyToServerConnectionFailed() {
            members.forEach(HttpFilters::proxyToServerConnectionFailed);
        }

        @Override
        public void proxyToServerConnectionSucceeded(FullFlowContext serverContext) {
            members.forEach(f -> f.proxyToServerConnectionSucceeded(serverContext));
        }

        @Override
        public boolean proxyToServerAllowMitm() {
            for (HttpFilters f : members) {
                if (!f.proxyToServerAllowMitm()) return false;
            }
            return true;
        }

        @Override
        public boolean proxyToServerAllowMitm(ClientHello clientHello) {
            for (HttpFilters f : members) {
                if (!f.proxyToServerAllowMitm(clientHello)) return false;
            }
            return true;
        }

        @Override
        public boolean proxyToServerAllowOfflineMitm() {
            for (HttpFilters f : members) {
                if (f.proxyToServerAllowOfflineMitm()) return true;
            }
            return false;
        }

        @Override
        public DestinationPolicy.Allowance destinationAllowance() {
            DestinationPolicy.Allowance combined = DestinationPolicy.Allowance.NONE;
            for (HttpFilters f : members) {
                combined = combined.plus(f.destinationAllowance());
            }
            return combined;
        }

        @Override
        public TlsServerIdentity proxyToServerTlsIdentity(String serverHostAndPort) {
            for (HttpFilters f : members) {
                TlsServerIdentity identity = f.proxyToServerTlsIdentity(serverHostAndPort);
                if (identity != null) return identity;
            }
            return null;
        }

        @Override
        public void webSocketFrameReceived(WebSocketFrame frame, boolean fromClient) {
            members.forEach(f -> f.webSocketFrameReceived(frame, fromClient));
        }

        @Override
        public void webSocketFrameReceived(Supplier<byte[]> frameBytes, boolean fromClient) {
            members.forEach(f -> f.webSocketFrameReceived(frameBytes, fromClient));
        }

        @Override
        public WebSocketFrame filterWebSocketFrame(WebSocketFrame frame, boolean fromClient) {
            WebSocketFrame f = frame;
            for (HttpFilters member : members) {
                f = member.filterWebSocketFrame(f, fromClient);
                if (f == null) return null;
            }
            return f;
        }

        @Override
        public boolean takesTruncatedWebSocketFrames() {
            return members.stream().allMatch(HttpFilters::takesTruncatedWebSocketFrames);
        }

        @Override
        public WebSocketMessage filterWebSocketMessage(WebSocketMessage message, boolean fromClient) {
            WebSocketMessage m = message;
            for (HttpFilters member : members) {
                m = member.filterWebSocketMessage(m, fromClient);
                if (m == null) return null;
            }
            return m;
        }

        @Override
        public List<WebSocketMessage> filterWebSocketMessages(WebSocketMessage message, boolean fromClient) {
            List<WebSocketMessage> messages = List.of(message);
            for (HttpFilters member : members) {
                List<WebSocketMessage> next = new ArrayList<>(messages.size());
                for (WebSocketMessage m : messages) {
                    List<WebSocketMessage> out = member.filterWebSocketMessages(m, m.fromClient());
                    if (out == null) continue;
                    for (WebSocketMessage o : out) {
                        if (o != null) next.add(o);
                    }
                }
                messages = next;
            }
            return messages;
        }
    }
}

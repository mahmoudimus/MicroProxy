package org.microproxy.impl;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.Locale;
import java.util.function.Predicate;
import org.microproxy.FullFlowContext;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpUtil;
import org.microproxy.http.HttpVersion;
import org.microproxy.http.LastHttpContent;

/**
 * A user's request on its way through an agent of the inverting proxy's protocol, as the proxy's
 * exchange logic sees it: an HTTP/1.1 connection to a server, for this one exchange. What the proxy
 * writes to it is the body of the answer to the agent's fetch, and what it reads is the body of the
 * agent's {@code POST} ({@link InvertingProxyListener}), each through a {@link BytePipe} of the
 * exchange's.
 */
final class InvertingProxyExchange extends ServerConnection {

    /** What the protocol's fields begin with: none passes from a user to an agent, or back. */
    static final String FIELD_PREFIX = "x-inverting-proxy-";

    /** Whether a field is the protocol's own, in any case, or with {@code _} for {@code -}. */
    static final Predicate<String> OWN_FIELD =
            name -> name.length() > FIELD_PREFIX.length()
                    && name.replace('_', '-').toLowerCase(Locale.ROOT).startsWith(FIELD_PREFIX);

    /** An answer of the agent's, or any server's, that is refused, and why, for the user's flow. */
    static final class RefusedAnswer extends IOException {
        final String details;

        RefusedAnswer(String details, String message) {
            super(message);
            this.details = details;
        }

        /** {@return the details of the refused answer that {@code failure} comes from, or null} */
        static String detailsOf(org.microproxy.ProxyFailure failure) {
            if (!(failure instanceof org.microproxy.ProxyFailure.BadServerResponse bad)) return null;
            int depth = 0;
            for (Throwable t = bad.cause(); t != null && depth < 8; t = t.getCause(), depth++) {
                if (t instanceof RefusedAnswer refused) return refused.details;
            }
            return null;
        }
    }

    private final InvertingProxyExchanges.Exchange exchange;

    /**
     * @param exchange the exchange, which closing this ends
     */
    InvertingProxyExchange(DefaultHttpProxyServer server, InvertingProxyExchanges.Exchange exchange, String hostAndPort,
            ClientFlowContext flow) {
        this(server, exchange, hostAndPort, null, new FullFlowContext(flow, hostAndPort, null, null),
                new Pipes(exchange, server.idleTimeoutMillis()));
    }

    private InvertingProxyExchange(DefaultHttpProxyServer server, InvertingProxyExchanges.Exchange exchange,
            String hostAndPort, InetSocketAddress agent, FullFlowContext flow, Pipes pipes) {
        super(null, hostAndPort, null, true, new StreamSocket(pipes, exchange.response.input(pipes::readTimeout),
                        exchange.request.output(), agent, null),
                new ByteReader(exchange.response.input(pipes::readTimeout), server.ioBuffers),
                new PooledOutputStream(exchange.request.output(), server.ioBuffers), agent, flow, server.trackers);
        this.exchange = exchange;
        cluster = server.stats.cluster(null, hostAndPort);
        disconnectsLater = true; // (No connection of its own that trackers were told of.)
    }

    /** An agent has it: {@code flow}'s server is where that one connected from. */
    void fetched(ClientFlowContext flow) {
        refreshFlow(new FullFlowContext(flow, hostAndPort, null, exchange.agentAddress()));
    }

    /** One exchange, never kept. */
    @Override
    boolean multiplexed() {
        return true;
    }

    /** The agent would hand a {@code 100} on in place of the response. */
    @Override
    boolean takesExpect() {
        return false;
    }

    @Override
    boolean supportsWebSockets() {
        return false;
    }

    /** Nothing says that the agent did not act on it. */
    @Override
    boolean retryable(IOException e) {
        return false;
    }

    /** One HTTP/1.1 message, in one framing, with nothing in it for a connection. */
    @Override
    void writeRequestHead(HttpRequest request, boolean bodyFollows, boolean trailersAccepted) throws IOException {
        HttpHeaders headers = request.headers();
        headers.remove(HttpHeaderNames.CONNECTION);
        headers.remove(HttpHeaderNames.UPGRADE);
        headers.remove(HttpHeaderNames.TE);
        headers.remove(HttpHeaderNames.EXPECT);
        headers.remove("Keep-Alive");
        headers.removeIf(n -> n.toLowerCase(Locale.ROOT).startsWith("proxy-"));
        headers.removeIf(OWN_FIELD);
        // (Who the user is goes in the fetch's own field, for the agent to pass on or not.)
        TunnelIdentity.remove(headers, org.microproxy.AgentOptions.USER_HEADER);
        TunnelIdentity.remove(headers, TunnelIdentity.TOLD_HEADER);
        request.setProtocolVersion(HttpVersion.HTTP_1_1);
        if (bodyFollows && !headers.contains(HttpHeaderNames.CONTENT_LENGTH)) {
            HttpUtil.setTransferEncodingChunked(request, true);
        }
        HttpCodec.frame(request, true);
        writer.writeHead(request, true);
        if (!bodyFollows) exchange.request.end();
    }

    @Override
    void writeContent(HttpContent content) throws IOException {
        if (content instanceof LastHttpContent last) last.trailingHeaders().removeIf(OWN_FIELD);
        super.writeContent(content);
        if (content instanceof LastHttpContent) exchange.request.end();
    }

    @Override
    void writeEnd(HttpHeaders trailers) throws IOException {
        super.writeEnd(withoutOwn(trailers));
        exchange.request.end();
    }

    private static HttpHeaders withoutOwn(HttpHeaders trailers) {
        if (trailers == null || trailers.names().stream().noneMatch(OWN_FIELD)) return trailers;
        HttpHeaders copy = trailers.copy();
        copy.removeIf(OWN_FIELD);
        return copy;
    }

    /**
     * {@inheritDoc}
     *
     * <p>Refuses what an agent of this protocol cannot mean: an interim response, which stands in
     * place of the real one; and a message whose end cannot be told from a cut.
     */
    @Override
    HttpResponse readResponse(HttpCodec.Limits limits) throws IOException {
        HttpResponse response = super.readResponse(limits);
        if (response == null) return null;
        int status = response.status().code();
        if (status < 200) {
            throw new RefusedAnswer("inverting_proxy_interim_response",
                    "the agent answered " + status + ", which hides its backend's real answer");
        }
        HttpHeaders headers = response.headers();
        boolean length = headers.contains(HttpHeaderNames.CONTENT_LENGTH);
        boolean coded = headers.contains(HttpHeaderNames.TRANSFER_ENCODING);
        if (!response.protocolVersion().isKeepAliveDefault() || length == coded
                || coded && !(headers.getAll(HttpHeaderNames.TRANSFER_ENCODING).size() == 1
                        && HttpUtil.isTransferEncodingChunked(response)
                        && headers.get(HttpHeaderNames.TRANSFER_ENCODING).strip().equalsIgnoreCase("chunked"))) {
            throw new RefusedAnswer("inverting_proxy_response_framing",
                    "the agent's answer does not say, in one way, where its body stops");
        }
        // (The agent frames every response, these too, which have no body: a 204 may not say it has one.)
        if (status == 204 || status == 304) headers.remove(HttpHeaderNames.TRANSFER_ENCODING);
        headers.removeIf(OWN_FIELD);
        return response;
    }

    @Override
    MessageBody responseBody(Framing framing, HttpCodec.Limits limits) {
        return new TunnelIdentity.StrippedTrailers(super.responseBody(framing, limits), OWN_FIELD);
    }

    @Override
    void closeSockets() {
        // (Its exchange has let go of it only once the whole response was read.)
        exchange.close(!inExchange);
        super.closeSockets();
    }

    /** The exchange's pipes, as the stream of a {@link StreamSocket}. */
    private static final class Pipes implements StreamSocket.Stream {
        private final InvertingProxyExchanges.Exchange exchange;
        private volatile int readTimeout;

        Pipes(InvertingProxyExchanges.Exchange exchange, int readTimeout) {
            this.exchange = exchange;
            this.readTimeout = Math.max(0, readTimeout);
        }

        @Override
        public void setReadTimeout(int millis) {
            readTimeout = millis;
        }

        @Override
        public int readTimeout() {
            return readTimeout;
        }

        @Override
        public void endTunnelOutput() {
            exchange.request.end();
        }

        @Override
        public void closeTunnel() {
            exchange.close(false);
        }

        @Override
        public void cutTunnel() {
            exchange.close(false);
        }

        @Override
        public String logPrefix() {
            return "[inverting-proxy " + exchange.id + "] ";
        }
    }
}

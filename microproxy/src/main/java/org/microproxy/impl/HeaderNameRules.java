package org.microproxy.impl;

import java.io.IOException;
import java.lang.System.Logger.Level;
import org.microproxy.HeadersWithUnderscoresAction;
import org.microproxy.ResponseFlag;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.LastHttpContent;

/**
 * The rules on the names of a client's request headers and trailers that a {@link
 * org.microproxy.ProtocolPolicy} sets: {@link HeadersWithUnderscoresAction}, Envoy's {@code
 * headers_with_underscores_action}. {@link ClientConnection} applies them once to each request,
 * whatever its protocol, before the trackers, the authenticator and the filters see it, and to the
 * request's trailers ({@link #checkTrailers}) once they have been read, before they go on.
 *
 * <p>HTTP/2 and HTTP/3 pseudo-headers never reach the request's {@link HttpHeaders} (they become
 * its method, target and {@code Host}), so they are never affected.
 */
final class HeaderNameRules {

    /** The response code details of a request refused for an underscore in a header name, as Envoy's. */
    static final String UNEXPECTED_UNDERSCORE = "unexpected_underscore";

    private static final System.Logger LOG = System.getLogger(HeaderNameRules.class.getName());

    private HeaderNameRules() {}

    /**
     * Applies {@code action} to {@code headers}: with {@link HeadersWithUnderscoresAction#DROP_HEADER}
     * every field whose name contains an underscore is removed (each counted in {@code
     * downstream_rq_headers_with_underscores_dropped}); with {@link
     * HeadersWithUnderscoresAction#REJECT_REQUEST} a request with one is refused (counted in {@code
     * downstream_rq_headers_with_underscores_rejected}), its headers left as they are.
     *
     * @param action the policy's action
     * @param headers a request's headers (or trailers), changed in place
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
        stats.underscores.dropped(underscored, headers);
        headers.removeIf(HeaderNameRules::hasUnderscore);
        stats.rqHeadersWithUnderscoresDropped.add(underscored);
        return true;
    }

    /**
     * Wraps a request body so that {@code action} applies to its trailers as well, as Envoy's codecs
     * apply it to every header block: when the body's end is read, an underscored trailer field is
     * removed ({@code DROP_HEADER}) before anyone sees the trailers, or ({@code REJECT_REQUEST}) the
     * read fails with an {@link HttpParseException} ({@code 400}) after {@code flow} has been given the
     * {@code DPE} flag and the details {@value #UNEXPECTED_UNDERSCORE}, so the trailers never go on;
     * {@link #refused} then tells the exchange why. Counted as {@link #admit} counts.
     *
     * @return {@code body} itself under {@link HeadersWithUnderscoresAction#ALLOW}
     */
    static MessageBody checkTrailers(HeadersWithUnderscoresAction action, MessageBody body, ClientFlowContext flow,
            ProxyStats.HttpStats stats) {
        return checkTrailers(action, null, body, flow, stats);
    }

    /**
     * As {@link #checkTrailers(HeadersWithUnderscoresAction, MessageBody, ClientFlowContext, ProxyStats.HttpStats)},
     * and removes the trailers whose names are {@code not} a client's to send; null for none.
     */
    static MessageBody checkTrailers(HeadersWithUnderscoresAction action, java.util.function.Predicate<String> not,
            MessageBody body, ClientFlowContext flow, ProxyStats.HttpStats stats) {
        return action == HeadersWithUnderscoresAction.ALLOW && not == null ? body
                : new CheckedTrailers(action, not, body, flow, stats);
    }

    /** Whether {@code body} ({@link #checkTrailers}) failed because its trailers were refused. */
    static boolean refused(MessageBody body) {
        if (body instanceof DecompressedBody d) return refused(d.compressed());
        return body instanceof CheckedTrailers checked && checked.refused;
    }

    /**
     * Says that fields were dropped: at WARNING the first time and then at most every {@link
     * #EVERY_NANOS}, as a server that wanted one answers with an error that does not say why; the
     * others at DEBUG. One for each proxy.
     */
    static final class Notice {
        static final long EVERY_NANOS = java.util.concurrent.TimeUnit.MINUTES.toNanos(10);

        private final java.util.function.LongSupplier clock;
        /** When the next line at WARNING may come; 0 before the first. */
        private final java.util.concurrent.atomic.AtomicLong next = new java.util.concurrent.atomic.AtomicLong();

        Notice(java.util.function.LongSupplier clock) {
            this.clock = clock;
        }

        void dropped(int fields, HttpHeaders headers) {
            long now = clock.getAsLong();
            long due = next.get();
            long after = now + EVERY_NANOS;
            boolean first = (due == 0 || now - due >= 0) && next.compareAndSet(due, after == 0 ? 1 : after);
            Level level = first ? Level.WARNING : Level.DEBUG;
            if (!LOG.isLoggable(level)) return;
            LOG.log(level, "dropped request headers with an underscore in the name: " + names(headers) + (first
                    ? ". Some servers read it as a hyphen, which rules on headers do not see. For servers that need such headers:"
                            + " --headers-with-underscores allow (headers_with_underscores_action). More are logged at debug"
                            + " level, and here at most every ten minutes" : " (" + fields + ")"));
        }
    }

    /** The first few names with an underscore, cut to a length that suits a log line. */
    private static String names(HttpHeaders headers) {
        StringBuilder names = new StringBuilder();
        for (int i = 0, n = headers.size(); i < n && names.length() < DecisionLog.MAX_VALUE; i++) {
            if (hasUnderscore(headers.nameAt(i))) names.append(names.isEmpty() ? "" : ", ").append(headers.nameAt(i));
        }
        return names.length() <= DecisionLog.MAX_VALUE ? names.toString() : names.substring(0, DecisionLog.MAX_VALUE) + "...";
    }

    private static boolean hasUnderscore(String name) {
        return name.indexOf('_') >= 0;
    }

    /** A request body whose trailers are checked once, when its end is read. */
    private static final class CheckedTrailers implements MessageBody {

        private final HeadersWithUnderscoresAction action;
        private final java.util.function.Predicate<String> not;
        private final MessageBody body;
        private final ClientFlowContext flow;
        private final ProxyStats.HttpStats stats;
        private boolean checked;
        /** Read by the exchange's thread after a relay thread failed ({@link #refused}). */
        private volatile boolean refused;

        CheckedTrailers(HeadersWithUnderscoresAction action, java.util.function.Predicate<String> not, MessageBody body,
                ClientFlowContext flow, ProxyStats.HttpStats stats) {
            this.action = action;
            this.not = not;
            this.body = body;
            this.flow = flow;
            this.stats = stats;
        }

        private void check(HttpHeaders trailers) throws HttpParseException {
            if (checked) return;
            checked = true;
            if (trailers != null && not != null) trailers.removeIf(not);
            if (trailers == null || trailers.isEmpty() || admit(action, trailers, stats)) return;
            refused = true;
            flow.addResponseFlag(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
            flow.setResponseCodeDetails(UNEXPECTED_UNDERSCORE);
            throw new HttpParseException(HttpResponseStatus.BAD_REQUEST, "request trailer name with an underscore");
        }

        @Override
        public boolean hasBody() {
            return body.hasBody();
        }

        @Override
        public long declaredLength() {
            return body.declaredLength();
        }

        @Override
        public boolean isDone() {
            return body.isDone();
        }

        @Override
        public HttpContent next() throws IOException {
            HttpContent content = body.next();
            if (content instanceof LastHttpContent last) check(last.trailingHeaders());
            return content;
        }

        @Override
        public int read(byte[] dst, int off, int len) throws IOException {
            int n = body.read(dst, off, len);
            if (n < 0) check(body.trailers());
            return n;
        }

        @Override
        public void awaitInput() throws IOException {
            body.awaitInput();
        }

        @Override
        public HttpHeaders trailers() {
            return body.trailers();
        }

        @Override
        public boolean hasBufferedInput() {
            return body.hasBufferedInput();
        }
    }
}

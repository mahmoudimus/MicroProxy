package org.microproxy.impl;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Set;
import java.util.random.RandomGenerator;
import org.microproxy.RetryBackoff;
import org.microproxy.RetryPolicy;
import org.microproxy.RetryPolicy.RetryOn;
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.LastHttpContent;

/**
 * The {@link RetryPolicy retry policy}'s state for one exchange: which failures and responses it
 * retries (as Envoy's {@code RetryStateImpl} decides), how many retries are left, and the waits
 * between them. Made only for a request the policy may send again ({@link #forRequest}); not
 * thread-safe (an exchange runs on one thread).
 */
final class Retries {

    /** Why an attempt failed before any of its response was relayed. */
    enum Failure {
        /** No connection could be made (refused, timed out, TLS handshake failed). */
        CONNECT_FAILURE,
        /** The server closed or reset the connection or stream before its response head, or sent a malformed one. */
        RESET,
        /** An HTTP/2 or HTTP/3 server refused the stream: it never processed the request. */
        REFUSED_STREAM,
        /** The attempt's per-try timeout ran out before the response head came. */
        PER_TRY_TIMEOUT
    }

    /** What the policy says about a failed attempt or a response. */
    enum Decision {
        /** Not a condition the policy retries: the failure or response stands. */
        NO,
        /** Send the request again (a retry has been taken). */
        RETRY,
        /** A condition the policy retries, but no retry is left: the failure or response stands, with {@code URX}. */
        LIMIT_EXCEEDED
    }

    private final RetryPolicy policy;
    private final Set<RetryOn> on;
    private int retried;
    /** What is left of the backoff budget in nanoseconds; -1 until the first wait. */
    private long budgetLeft = -1;

    private Retries(RetryPolicy policy) {
        this.policy = policy;
        this.on = policy.retryOn();
    }

    /**
     * The retry state for {@code request}, or null when {@code policy} cannot apply to it: there
     * is no policy (or it names no condition), the method is not one it may retry ({@link
     * #mayRetry}), or the body cannot be sent again: not read in full, or larger than {@link
     * RetryPolicy#maxReplayBytes()}.
     */
    static Retries forRequest(RetryPolicy policy, HttpRequest request, MessageBody body) {
        if (policy == null || policy.retryOn().isEmpty() || !mayRetry(policy, request)) return null;
        boolean replayable = request instanceof FullHttpRequest full ? full.content().length <= policy.maxReplayBytes()
                : body == null || !body.hasBody();
        return replayable ? new Retries(policy) : null;
    }

    /**
     * Whether {@code policy} may send {@code request} again, as far as its method and kind go: an
     * idempotent method (RFC 9110 section 9.2.2), or any with {@link RetryPolicy#retryNonIdempotent()};
     * never a {@code CONNECT} or an upgrade (a WebSocket's opening handshake).
     */
    static boolean mayRetry(RetryPolicy policy, HttpRequest request) {
        if (policy == null || policy.retryOn().isEmpty() || ProxyUtils.isCONNECT(request)
                || request.headers().contains(org.microproxy.http.HttpHeaderNames.UPGRADE)) {
            return false;
        }
        return policy.retryNonIdempotent() || idempotent(request.method());
    }

    /** RFC 9110's idempotent methods: {@code GET}, {@code HEAD}, {@code OPTIONS}, {@code TRACE}, {@code PUT}, {@code DELETE}. */
    static boolean idempotent(HttpMethod method) {
        return HttpMethod.GET.equals(method) || HttpMethod.HEAD.equals(method) || HttpMethod.OPTIONS.equals(method)
                || HttpMethod.TRACE.equals(method) || HttpMethod.PUT.equals(method) || HttpMethod.DELETE.equals(method);
    }

    RetryPolicy policy() {
        return policy;
    }

    /** How many retries have been taken. */
    int retried() {
        return retried;
    }

    /** The per-try timeout in nanoseconds, {@link Long#MAX_VALUE} for one too long to count in them; 0 for none. */
    long perTryTimeoutNanos() {
        return policy.perTryTimeout().map(ByteReader::nanos).orElse(0L);
    }

    /**
     * Whether the policy retries an attempt that failed with {@code failure}, as Envoy's {@code
     * wouldRetryFromReset}: {@code reset}, {@code 5xx} and {@code gateway-error} retry every
     * failure; {@code connect-failure} and {@code refused-stream} only their own.
     */
    boolean retries(Failure failure) {
        if (on.contains(RetryOn.RESET) || on.contains(RetryOn.FIVE_XX) || on.contains(RetryOn.GATEWAY_ERROR)) {
            return true;
        }
        return switch (failure) {
            case CONNECT_FAILURE -> on.contains(RetryOn.CONNECT_FAILURE);
            case REFUSED_STREAM -> on.contains(RetryOn.REFUSED_STREAM);
            case RESET, PER_TRY_TIMEOUT -> false;
        };
    }

    /** Whether the policy retries a final response with {@code status}, as Envoy's {@code wouldRetryFromHeaders}. */
    boolean retries(int status) {
        if (on.contains(RetryOn.FIVE_XX) && status >= 500 && status <= 599) return true;
        if (on.contains(RetryOn.GATEWAY_ERROR) && (status == 502 || status == 503 || status == 504)) return true;
        if (on.contains(RetryOn.RETRIABLE_4XX) && status == 409) return true;
        return on.contains(RetryOn.RETRIABLE_STATUS_CODES) && policy.retriableStatusCodes().contains(status);
    }

    /** Decides about an attempt that failed with {@code failure}, taking a retry if one is due. */
    Decision decide(Failure failure) {
        return retries(failure) ? take() : Decision.NO;
    }

    /** Decides about a final response with {@code status}, taking a retry if one is due. */
    Decision decide(int status) {
        return retries(status) ? take() : Decision.NO;
    }

    private Decision take() {
        if (retried >= policy.numRetries()) return Decision.LIMIT_EXCEEDED;
        retried++;
        return Decision.RETRY;
    }

    /**
     * How long to wait before the retry just taken: the backoff's {@link RetryBackoff#delay(int)
     * delay(retried)}, shortened to what is left of its budget ({@code defaultBudgetNanos} for a
     * backoff with the default budget), which the wait then draws on.
     *
     * @param random where the jitter comes from; null for a thread-local one
     */
    long nextWaitNanos(RandomGenerator random, long defaultBudgetNanos) {
        RetryBackoff backoff = policy.backoff();
        if (backoff.isNone() || retried < 1) return 0;
        if (budgetLeft < 0) {
            budgetLeft = backoff.isUnbudgeted() ? Long.MAX_VALUE
                    : backoff.budget().map(java.time.Duration::toNanos).orElse(defaultBudgetNanos);
        }
        long wait = Math.min(budgetLeft, (random == null ? backoff.delay(retried) : backoff.delay(retried, random)).toNanos());
        if (budgetLeft != Long.MAX_VALUE) budgetLeft -= wait;
        return Math.max(0, wait);
    }

    /**
     * A request body whose first pieces, {@code read}, were read ahead to see whether it fits the
     * replay limit and did not: they come first, then the rest of {@code rest}, as if nothing had
     * been read. {@code taken} of their bytes were taken from {@code held} (null for nothing), and
     * go back as they are read.
     */
    static MessageBody readAhead(List<HttpContent> read, MessageBody rest, HeldBytes.Share held, long taken) {
        return new ReadAhead(read, rest, held, taken);
    }

    private static final class ReadAhead implements MessageBody {
        private final Deque<HttpContent> pieces;
        private final MessageBody rest;
        /** The last piece was among those read ahead: {@link #rest} has nothing more. */
        private final LastHttpContent last;
        /** The piece {@link #read} is part-way through, and where in it. */
        private byte[] current;
        private int offset;

        private final HeldBytes.Share held;
        private long taken;

        ReadAhead(List<HttpContent> read, MessageBody rest, HeldBytes.Share held, long taken) {
            this.held = held;
            this.taken = taken;
            this.pieces = new ArrayDeque<>(read);
            this.rest = rest;
            LastHttpContent end = null;
            for (HttpContent piece : read) {
                if (piece instanceof LastHttpContent l) end = l;
            }
            this.last = end;
        }

        @Override
        public boolean hasBody() {
            return true;
        }

        @Override
        public long declaredLength() {
            return rest.declaredLength();
        }

        @Override
        public boolean isDone() {
            return pieces.isEmpty() && current == null && (last != null || rest.isDone());
        }

        @Override
        public HttpContent next() throws IOException {
            if (current != null) {
                // Part-way through a piece by read(): the rest of it, then on as before.
                byte[] left = java.util.Arrays.copyOfRange(current, offset, current.length);
                current = null;
                HttpContent piece = poll();
                if (piece instanceof LastHttpContent l) {
                    return new org.microproxy.http.DefaultLastHttpContent(left, l.trailingHeaders());
                }
                return new org.microproxy.http.DefaultHttpContent(left);
            }
            HttpContent piece = poll();
            if (piece != null) return piece;
            return last != null ? null : rest.next();
        }

        @Override
        public int read(byte[] dst, int off, int len) throws IOException {
            if (ahead()) {
                int n = Math.min(len, current.length - offset);
                System.arraycopy(current, offset, dst, off, n);
                offset += n;
                if (offset == current.length) {
                    current = null;
                    poll();
                }
                return n;
            }
            return last != null ? -1 : rest.read(dst, off, len);
        }

        private HttpContent poll() {
            HttpContent piece = pieces.poll();
            if (piece != null && taken > 0) {
                long back = Math.min(taken, piece.contentLength());
                taken -= back;
                held.give(back);
            }
            return piece;
        }

        /** Whether bytes read ahead are left: those of {@link #current}. */
        private boolean ahead() {
            while (current == null && !pieces.isEmpty()) {
                HttpContent piece = pieces.peek();
                if (piece.contentLength() > 0) {
                    current = piece.content();
                    offset = 0;
                    break;
                }
                poll();
            }
            return current != null;
        }

        @Override
        public void awaitInput() throws IOException {
            if (!ahead() && last == null) rest.awaitInput();
        }

        @Override
        public HttpHeaders trailers() {
            return last != null ? last.trailingHeaders() : rest.trailers();
        }

        @Override
        public boolean hasBufferedInput() {
            return current != null || !pieces.isEmpty() || rest.hasBufferedInput();
        }
    }
}

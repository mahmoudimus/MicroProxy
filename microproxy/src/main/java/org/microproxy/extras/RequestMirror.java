package org.microproxy.extras;

import static java.nio.charset.StandardCharsets.ISO_8859_1;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiPredicate;
import java.util.random.RandomGenerator;
import org.microproxy.FlowContext;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersBuilder.Body;
import org.microproxy.HttpFiltersSource;
import org.microproxy.SelectiveFilters;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.LastHttpContent;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.StatsSource;

/**
 * Copies a share of requests to a second upstream and discards its replies, as Envoy's {@code
 * request_mirror_policies}: to try a new version of a service on real traffic without the
 * clients ever seeing its answers.
 *
 * <pre>{@code
 * RequestMirror mirror = RequestMirror.builder()
 *         .target(URI.create("http://staging.internal:8080"))
 *         .percent(10)                                   // default 100
 *         .when((request, flow) -> !request.method().equals(HttpMethod.DELETE))
 *         .build();
 * MicroProxy.bootstrap().plusFiltersSource(mirror).start();
 * }</pre>
 *
 * <p>What a copy is:
 *
 * <ul>
 *   <li>The request as it leaves the filters before the mirror, sent over HTTP/1.1 on a connection
 *       of its own ({@code Connection: close}) to the target, in origin form ({@code GET /path
 *       HTTP/1.1}). Its {@code Host} is the request's with {@code -shadow} appended to the host
 *       name, before any port ({@code api.example.com:8443} becomes {@code
 *       api.example.com-shadow:8443}), as Envoy does; {@link Builder#hostSuffix(boolean)
 *       hostSuffix(false)} keeps it as it is. Hop-by-hop headers are not copied.
 *   <li>The body is copied piece by piece as the proxy reads it, and sent as it arrives: a known
 *       {@code Content-Length} is kept, otherwise a body is sent chunked (with its trailers).
 *   <li>The mirror's response is read and thrown away; the client only ever sees the real one.
 * </ul>
 *
 * <p>A copy never slows the real exchange: the connection's thread only hands body pieces to the
 * copy's own virtual thread. Each copy may hold at most {@link Builder#bufferBytes} bytes the
 * mirror has not taken yet; when a piece would go over, the copy is abandoned (its connection to
 * the mirror is closed) and counted as dropped, and the real exchange goes on. At most {@link
 * Builder#maxInFlight} copies run at once; requests over that are not copied (dropped too). A
 * mirror that cannot be reached, fails or does not answer within {@link Builder#timeout} counts
 * as a failure, and changes nothing for the client either.
 *
 * <p>{@code CONNECT} requests and upgrades (WebSocket) are never copied; the requests inside an
 * intercepted session are, one by one. Requests that are not copied keep the proxy's fast path
 * for their bodies ({@link SelectiveFilters}); copied ones have their request bodies read piece by
 * piece, and their response bodies keep it. Place the mirror last among the filters: then it copies
 * the request as the server gets it, and requests that earlier filters answer themselves are not
 * copied.
 *
 * <p>Stats ({@link StatsSource}, prefix {@code mirror}): {@code mirror.sent} (copies sent in full
 * whose response head arrived), {@code mirror.dropped} (abandoned when the buffer filled, when too
 * many copies were in flight, or when the client's request never completed), {@code
 * mirror.failed} (the mirror refused the connection, broke it, sent no valid response in time) and
 * the gauge {@code mirror.active} (copies in flight).
 */
public final class RequestMirror implements HttpFiltersSource, StatsSource {

    private static final System.Logger LOG = System.getLogger(RequestMirror.class.getName());

    /** Headers a copy does not take from the request: hop by hop, or framing the copy sets itself. */
    private static final Set<String> NOT_COPIED = Set.of("host", "content-length", "transfer-encoding", "connection",
            "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate", "te", "trailer", "upgrade",
            "expect", "http2-settings");

    /** Set off copies that outlive their timeout; one daemon thread for every mirror. */
    private static final ScheduledThreadPoolExecutor TIMER = timer();

    /** Tells a copy's thread to stop. */
    private static final Object ABORT = new Object();

    private final String targetHost;
    private final int targetPort;
    private final double percent;
    private final long bufferBytes;
    private final int maxInFlight;
    private final Duration timeout;
    private final boolean hostSuffix;
    private final BiPredicate<HttpRequest, FlowContext> when;
    private final RandomGenerator random;
    private final ReentrantLock randomLock = new ReentrantLock();

    private final LongAdder sent = new LongAdder();
    private final LongAdder dropped = new LongAdder();
    private final LongAdder failed = new LongAdder();
    private final AtomicInteger active = new AtomicInteger();

    private RequestMirror(Builder b) {
        targetHost = b.targetHost;
        targetPort = b.targetPort;
        percent = b.percent;
        bufferBytes = b.bufferBytes;
        maxInFlight = b.maxInFlight;
        timeout = b.timeout;
        hostSuffix = b.hostSuffix;
        when = b.when;
        random = b.random;
    }

    private static ScheduledThreadPoolExecutor timer() {
        ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1, r -> {
            Thread t = new Thread(r, "microproxy-mirror-timer");
            t.setDaemon(true);
            return t;
        });
        timer.setRemoveOnCancelPolicy(true);
        return timer;
    }

    /**
     * Starts a builder; {@link Builder#target(URI)} must be set.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Parses the command line's {@code <url>[,<percent>]}: {@code http://host:port} or {@code
     * host:port}, and the share of requests to copy, {@code 0} to {@code 100} (default {@code
     * 100}).
     *
     * @param spec the target and optional percentage
     * @return a mirror with the other settings at their defaults
     * @throws IllegalArgumentException if {@code spec} is not of that form
     */
    public static RequestMirror of(String spec) {
        Objects.requireNonNull(spec, "spec");
        String s = spec.strip();
        int comma = s.lastIndexOf(',');
        Builder b = builder();
        if (comma >= 0) {
            String share = s.substring(comma + 1).strip();
            s = s.substring(0, comma).strip();
            try {
                b.percent(Double.parseDouble(share));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("mirror percentage is not a number: " + share, e);
            }
        }
        if (s.isEmpty()) throw new IllegalArgumentException("mirror needs a target: <url>[,<percent>]");
        return b.target(s).build();
    }

    /** {@return the mirror's address, as {@code host:port}} */
    public String target() {
        return (targetHost.indexOf(':') >= 0 ? "[" + targetHost + "]" : targetHost) + ":" + targetPort;
    }

    /** {@return the share of requests copied, in percent} */
    public double percent() {
        return percent;
    }

    /** {@return copies sent in full whose response head arrived} */
    public long sent() {
        return sent.sum();
    }

    /**
     * {@return copies abandoned: their buffer filled, too many were in flight, or the client's
     * request never completed}
     */
    public long dropped() {
        return dropped.sum();
    }

    /** {@return copies the mirror refused, broke off or did not answer in time} */
    public long failed() {
        return failed.sum();
    }

    /** {@return copies in flight now} */
    public int active() {
        return active.get();
    }

    /**
     * Registers {@code <prefix>.sent}, {@code <prefix>.dropped} and {@code <prefix>.failed}
     * (counters) and {@code <prefix>.active} (gauge). A proxy with metrics registers the mirrors
     * among its filters itself, as {@code mirror} ({@link StatsSource}).
     *
     * @param registry the registry to add the metrics to
     * @param prefix the names' prefix, such as {@code mirror}
     */
    @Override
    public void registerStats(StatsRegistry registry, String prefix) {
        registry.counter(prefix + ".sent", "Requests copied to the mirror in full", sent::sum);
        registry.counter(prefix + ".dropped", "Copies abandoned: buffer full, too many in flight or request incomplete",
                dropped::sum);
        registry.counter(prefix + ".failed", "Copies the mirror refused, broke off or did not answer in time",
                failed::sum);
        registry.gauge(prefix + ".active", "Copies in flight", active::get);
    }

    /** {@return {@code mirror}, the prefix a proxy registers the mirror's stats under} */
    @Override
    public String statsPrefix() {
        return "mirror";
    }

    @Override
    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
        if (HttpMethod.CONNECT.equals(originalRequest.method())
                || originalRequest.headers().contains(HttpHeaderNames.UPGRADE)) {
            return null;
        }
        if (when != null) {
            try {
                if (!when.test(originalRequest, flowContext)) return null;
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "mirror condition failed; not copying this request", e);
                return null;
            }
        }
        // Not sampled: no filters at all, so the request keeps the fast path.
        return sampled() ? new Exchange() : null;
    }

    private boolean sampled() {
        if (percent >= 100) return true;
        if (percent <= 0) return false;
        double draw;
        if (random == null) {
            draw = ThreadLocalRandom.current().nextDouble();
        } else {
            randomLock.lock();
            try {
                draw = random.nextDouble();
            } finally {
                randomLock.unlock();
            }
        }
        return draw * 100 < percent;
    }

    // ---------------------------------------------------------------------------------------
    // The copy of one request
    // ---------------------------------------------------------------------------------------

    /** The mirror's filters for one exchange: they read the request and feed its copy. */
    private final class Exchange implements SelectiveFilters {
        private boolean headSeen;
        private Copy copy;

        @Override
        public boolean sees(Body stream) {
            return stream == Body.REQUEST;
        }

        @Override
        public HttpResponse clientToProxyRequest(HttpObject httpObject) {
            if (httpObject instanceof HttpRequest request && !headSeen) {
                headSeen = true;
                copy = start(request);
            }
            Copy c = copy;
            if (c == null) return null;
            if (httpObject instanceof HttpContent content) c.offer(content.content());
            if (httpObject instanceof LastHttpContent last) c.end(last.trailingHeaders());
            return null;
        }

        @Override
        public void exchangeEnded(boolean completed) {
            Copy c = copy;
            // The client's request never came in full: neither can its copy.
            if (c != null && !c.ended) c.abandon("the request did not complete");
        }
    }

    /** Starts copying {@code request}, or returns null when it cannot be copied. */
    private Copy start(HttpRequest request) {
        String head;
        try {
            head = head(request);
        } catch (IllegalArgumentException e) {
            LOG.log(Level.DEBUG, "not mirroring " + request.method() + " " + request.uri() + ": " + e.getMessage());
            return null;
        }
        while (true) {
            int now = active.get();
            if (now >= maxInFlight) {
                dropped.increment();
                LOG.log(Level.DEBUG, "not mirroring " + request.method() + " " + request.uri() + ": " + now
                        + " copies in flight");
                return null;
            }
            if (active.compareAndSet(now, now + 1)) break;
        }
        long contentLength = contentLength(request.headers());
        Copy copy = new Copy(head, request.method(), contentLength);
        try {
            Thread.ofVirtual().name("microproxy-mirror").start(copy);
        } catch (RuntimeException | OutOfMemoryError e) {
            active.decrementAndGet();
            copy.settle(Outcome.FAILED, e.toString());
            return null;
        }
        return copy;
    }

    /** The copy's request line and headers, without framing headers or the closing empty line. */
    private String head(HttpRequest request) {
        String uri = request.uri();
        String target;
        String authority = null;
        int scheme = uri.indexOf("://");
        if (uri.startsWith("/") || uri.equals("*")) {
            target = uri;
        } else if (scheme > 0) {
            int start = scheme + 3;
            int end = start;
            while (end < uri.length() && "/?#".indexOf(uri.charAt(end)) < 0) end++;
            authority = uri.substring(start, end);
            int at = authority.lastIndexOf('@');
            if (at >= 0) authority = authority.substring(at + 1);
            target = end < uri.length() ? uri.substring(end) : "/";
            if (target.startsWith("?")) target = "/" + target;
        } else {
            throw new IllegalArgumentException("not an origin-form or absolute URI");
        }
        int hash = target.indexOf('#');
        if (hash >= 0) target = target.substring(0, hash);
        if (target.isEmpty()) target = "/";
        HttpHeaders headers = request.headers();
        String host = headers.get(HttpHeaderNames.HOST);
        if (host == null || host.isBlank()) host = authority;
        if (host == null || host.isBlank()) host = target();
        host = host.strip();
        if (hostSuffix) host = shadowHost(host);
        String method = request.method().name();
        if (!valid(method) || !valid(target) || target.indexOf(' ') >= 0 || !valid(host)) {
            throw new IllegalArgumentException("a request line or Host that cannot be sent");
        }
        Set<String> connectionOptions = new java.util.HashSet<>();
        for (String option : headers.getAllElements(HttpHeaderNames.CONNECTION)) {
            connectionOptions.add(option.strip().toLowerCase(Locale.ROOT));
        }
        StringBuilder out = new StringBuilder(256);
        out.append(method).append(' ').append(target).append(" HTTP/1.1\r\n");
        out.append("Host: ").append(host).append("\r\n");
        for (Map.Entry<String, String> h : headers) {
            String name = h.getKey();
            String lower = name.toLowerCase(Locale.ROOT);
            if (name.isEmpty() || name.charAt(0) == ':' || NOT_COPIED.contains(lower)
                    || connectionOptions.contains(lower) || !valid(name) || !valid(h.getValue())) {
                continue;
            }
            out.append(name).append(": ").append(h.getValue()).append("\r\n");
        }
        return out.toString();
    }

    /**
     * {@code host} with {@code -shadow} after the host name and before any port, as Envoy's
     * shadow writer does ({@code [::1]:80} becomes {@code [::1]-shadow:80}).
     */
    static String shadowHost(String host) {
        int portStart = -1;
        int close = host.lastIndexOf(']');
        int colon = host.lastIndexOf(':');
        if (colon > close && (close >= 0 || host.indexOf(':') == colon)) portStart = colon;
        return portStart < 0 ? host + "-shadow" : host.substring(0, portStart) + "-shadow" + host.substring(portStart);
    }

    /** The request's {@code Content-Length}, or -1 when it has none it can be framed by. */
    private static long contentLength(HttpHeaders headers) {
        if (headers.contains(HttpHeaderNames.TRANSFER_ENCODING)) return -1;
        String value = headers.get(HttpHeaderNames.CONTENT_LENGTH);
        if (value == null || headers.count(HttpHeaderNames.CONTENT_LENGTH) != 1) return -1;
        try {
            long n = Long.parseLong(value.strip());
            return n >= 0 ? n : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static boolean valid(String s) {
        return s.indexOf('\r') < 0 && s.indexOf('\n') < 0;
    }

    private enum Outcome { SENT, DROPPED, FAILED }

    /** The end of the request body, with its trailers. */
    private record End(HttpHeaders trailers) {}

    /**
     * One request's copy: body pieces queue up here, bounded in bytes, and its virtual thread
     * sends them to the mirror.
     */
    private final class Copy implements Runnable {
        private final String head;
        private final HttpMethod method;
        private final long contentLength;
        private final LinkedBlockingQueue<Object> pieces = new LinkedBlockingQueue<>();
        /** Bytes queued and not yet written to the mirror. */
        private final AtomicLong buffered = new AtomicLong();
        /** Whether the outcome has been counted; a copy has exactly one. */
        private final AtomicBoolean settled = new AtomicBoolean();
        private volatile Socket socket;
        private volatile ScheduledFuture<?> deadline;
        /** The request's last piece has been seen (the connection's thread only). */
        volatile boolean ended;

        Copy(String head, HttpMethod method, long contentLength) {
            this.head = head;
            this.method = method;
            this.contentLength = contentLength;
        }

        /** On the connection's thread: queues a copy of {@code content}, or abandons the copy. */
        void offer(byte[] content) {
            if (settled.get() || content.length == 0) return;
            if (buffered.addAndGet(content.length) > bufferBytes) {
                abandon("its buffer of " + bufferBytes + " bytes filled");
                return;
            }
            // The array is the proxy's, and may be reused once the piece has been forwarded.
            pieces.add(content.clone());
        }

        /** On the connection's thread: the request is complete; the copy has its timeout from now. */
        void end(HttpHeaders trailers) {
            ended = true;
            if (settled.get()) return;
            pieces.add(new End(trailers == null || trailers.isEmpty() ? null : trailers.copy()));
            try {
                deadline = TIMER.schedule(() -> {
                    fail("no response within " + timeout.toMillis() + " ms");
                    // Also ends the draining of a response whose head came in time.
                    close();
                }, timeout.toNanos(), TimeUnit.NANOSECONDS);
            } catch (RuntimeException e) {
                // The socket's read timeout still applies.
            }
            if (settled.get()) cancelDeadline();
        }

        void abandon(String why) {
            if (settle(Outcome.DROPPED, why)) close();
        }

        void fail(String why) {
            if (settle(Outcome.FAILED, why)) close();
        }

        /** Counts the copy's outcome, once; true if this call did. */
        boolean settle(Outcome outcome, String why) {
            if (!settled.compareAndSet(false, true)) return false;
            switch (outcome) {
                case SENT -> sent.increment();
                case DROPPED -> dropped.increment();
                case FAILED -> failed.increment();
            }
            pieces.clear();
            pieces.add(ABORT);
            if (outcome != Outcome.SENT && LOG.isLoggable(Level.DEBUG)) {
                LOG.log(Level.DEBUG, "mirror copy " + firstLine() + " to " + target() + " "
                        + outcome.name().toLowerCase(Locale.ROOT) + ": " + why);
            }
            return true;
        }

        private String firstLine() {
            int eol = head.indexOf('\r');
            return eol > 0 ? head.substring(0, eol) : head;
        }

        private void close() {
            cancelDeadline();
            Socket s = socket;
            if (s != null) {
                try {
                    s.close();
                } catch (IOException ignored) {
                    // closing anyway
                }
            }
        }

        private void cancelDeadline() {
            ScheduledFuture<?> d = deadline;
            if (d != null) d.cancel(false);
        }

        @Override
        public void run() {
            try {
                send();
            } catch (IOException | RuntimeException e) {
                fail(e.toString());
            } catch (InterruptedException e) {
                fail("interrupted");
            } finally {
                active.decrementAndGet();
                close();
            }
        }

        private void send() throws IOException, InterruptedException {
            Socket s = new Socket();
            socket = s;
            if (settled.get()) return;
            int millis = (int) Math.min(Integer.MAX_VALUE, Math.max(1, timeout.toMillis()));
            s.connect(new InetSocketAddress(targetHost, targetPort), millis);
            s.setSoTimeout(millis);
            OutputStream out = new BufferedOutputStream(s.getOutputStream(), 16 * 1024);
            Object first = next(out);
            if (first == ABORT) return;
            StringBuilder framing = new StringBuilder(head);
            boolean chunked = false;
            if (contentLength >= 0) {
                framing.append("Content-Length: ").append(contentLength).append("\r\n");
            } else if (first instanceof End) {
                if (HttpMethod.POST.equals(method) || HttpMethod.PUT.equals(method)
                        || HttpMethod.PATCH.equals(method)) {
                    framing.append("Content-Length: 0\r\n");
                }
            } else {
                chunked = true;
                framing.append("Transfer-Encoding: chunked\r\n");
            }
            framing.append("Connection: close\r\n\r\n");
            out.write(framing.toString().getBytes(ISO_8859_1));
            long written = 0;
            for (Object piece = first; ; piece = next(out)) {
                if (piece == ABORT) return;
                if (piece instanceof End end) {
                    if (contentLength >= 0 && written != contentLength) {
                        throw new IOException("body of " + written + " bytes, Content-Length " + contentLength);
                    }
                    if (chunked) writeLastChunk(out, end.trailers());
                    out.flush();
                    break;
                }
                byte[] bytes = (byte[]) piece;
                written += bytes.length;
                if (contentLength >= 0 && written > contentLength) {
                    throw new IOException("body longer than its Content-Length " + contentLength);
                }
                if (chunked) out.write((Integer.toHexString(bytes.length) + "\r\n").getBytes(ISO_8859_1));
                out.write(bytes);
                if (chunked) out.write(CRLF);
                buffered.addAndGet(-bytes.length);
            }
            InputStream in = s.getInputStream();
            int status;
            do {
                status = status(line(in));
                if (status >= 100 && status < 200) {
                    while (!line(in).isEmpty()) {
                        // an interim response's headers
                    }
                }
            } while (status >= 100 && status < 200);
            if (!settle(Outcome.SENT, "")) return;
            // Read and discard the rest, until the mirror closes or the deadline does.
            try {
                in.transferTo(OutputStream.nullOutputStream());
            } catch (IOException ignored) {
                // the copy counted as sent already
            }
        }

        /** The next piece, flushing what was written first when none is waiting. */
        private Object next(OutputStream out) throws IOException, InterruptedException {
            Object piece = pieces.poll();
            if (piece != null) return piece;
            out.flush();
            return pieces.take();
        }
    }

    private static final byte[] CRLF = {'\r', '\n'};

    private static void writeLastChunk(OutputStream out, HttpHeaders trailers) throws IOException {
        StringBuilder last = new StringBuilder("0\r\n");
        if (trailers != null) {
            for (Map.Entry<String, String> t : trailers) {
                if (t.getKey().isEmpty() || !valid(t.getKey()) || !valid(t.getValue())) continue;
                last.append(t.getKey()).append(": ").append(t.getValue()).append("\r\n");
            }
        }
        last.append("\r\n");
        out.write(last.toString().getBytes(ISO_8859_1));
    }

    private static int status(String statusLine) throws IOException {
        String[] parts = statusLine.split(" ", 3);
        if (parts.length < 2 || !parts[0].startsWith("HTTP/")) throw new IOException("bad response: " + statusLine);
        try {
            return Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            throw new IOException("bad response: " + statusLine, e);
        }
    }

    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream(64);
        int c;
        while ((c = in.read()) >= 0 && c != '\n') {
            if (b.size() > 65536) throw new IOException("response line too long");
            b.write(c);
        }
        if (c < 0) throw new IOException("the mirror closed the connection before a whole response head");
        String s = b.toString(ISO_8859_1);
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }

    /** Configures a {@link RequestMirror}. */
    public static final class Builder {
        private String targetHost;
        private int targetPort;
        private double percent = 100;
        private long bufferBytes = 1 << 20;
        private int maxInFlight = 1024;
        private Duration timeout = Duration.ofSeconds(15);
        private boolean hostSuffix = true;
        private BiPredicate<HttpRequest, FlowContext> when;
        private RandomGenerator random;

        private Builder() {}

        /**
         * Where copies go: an {@code http://host[:port]} URL (port 80 by default) without a path,
         * query or credentials. Copies are sent over plain HTTP/1.1.
         *
         * @param target the mirror's URL
         * @return this builder
         * @throws IllegalArgumentException if it is not such a URL
         */
        public Builder target(URI target) {
            Objects.requireNonNull(target, "target");
            if (!"http".equalsIgnoreCase(target.getScheme())) {
                throw new IllegalArgumentException("mirror target must be an http:// URL: " + target);
            }
            if (target.getHost() == null || target.getHost().isEmpty()) {
                throw new IllegalArgumentException("mirror target has no host: " + target);
            }
            if (target.getRawUserInfo() != null || target.getRawQuery() != null || target.getRawFragment() != null
                    || (target.getRawPath() != null && !target.getRawPath().isEmpty()
                            && !target.getRawPath().equals("/"))) {
                throw new IllegalArgumentException("mirror target is a host and port only: " + target);
            }
            String host = target.getHost();
            if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
            this.targetHost = host;
            this.targetPort = target.getPort() < 0 ? 80 : target.getPort();
            return this;
        }

        /**
         * Where copies go, as {@code http://host[:port]} or {@code host:port} ({@code [v6]:port}
         * for an IPv6 address).
         *
         * @param target the mirror's URL or address
         * @return this builder
         * @throws IllegalArgumentException if it is neither
         */
        public Builder target(String target) {
            Objects.requireNonNull(target, "target");
            String t = target.strip();
            if (!t.contains("://")) {
                int colon = t.lastIndexOf(':');
                if (colon <= 0 || colon < t.lastIndexOf(']')) {
                    throw new IllegalArgumentException("mirror target needs a port, or a URL: " + target);
                }
                t = "http://" + t;
            }
            try {
                return target(new URI(t));
            } catch (URISyntaxException e) {
                throw new IllegalArgumentException("bad mirror target: " + target, e);
            }
        }

        /**
         * The share of requests to copy, {@code 0} to {@code 100} (default {@code 100}: every
         * request), as Envoy's {@code runtime_fraction}.
         *
         * @param percent the percentage of requests copied
         * @return this builder
         */
        public Builder percent(double percent) {
            if (!(percent >= 0 && percent <= 100)) {
                throw new IllegalArgumentException("mirror percentage must be 0 to 100: " + percent);
            }
            this.percent = percent;
            return this;
        }

        /**
         * Bytes of one request's body that may wait for the mirror (default 1 MiB, Envoy's
         * per-connection buffer limit); a copy that would hold more is abandoned and counted in
         * {@code mirror.dropped}.
         *
         * @param bufferBytes the limit, at least 1
         * @return this builder
         */
        public Builder bufferBytes(long bufferBytes) {
            if (bufferBytes < 1) throw new IllegalArgumentException("mirror buffer must be at least 1 byte");
            this.bufferBytes = bufferBytes;
            return this;
        }

        /**
         * Copies that may be in flight at once (default 1024, Envoy's default {@code
         * max_requests} for a cluster); requests over it are not copied and count in {@code
         * mirror.dropped}.
         *
         * @param maxInFlight the limit, at least 1
         * @return this builder
         */
        public Builder maxInFlight(int maxInFlight) {
            if (maxInFlight < 1) throw new IllegalArgumentException("mirror maxInFlight must be at least 1");
            this.maxInFlight = maxInFlight;
            return this;
        }

        /**
         * How long a copy may take to connect, for each read, and from the end of the request to
         * the end of the mirror's response (default 15 seconds, Envoy's route timeout); a copy
         * that has no response head by then counts in {@code mirror.failed}.
         *
         * @param timeout the timeout, positive
         * @return this builder
         */
        public Builder timeout(Duration timeout) {
            if (timeout.isNegative() || timeout.isZero()) throw new IllegalArgumentException("must be positive");
            this.timeout = timeout;
            return this;
        }

        /**
         * Whether a copy's {@code Host} gets {@code -shadow} after its host name (default true);
         * false sends it unchanged, as Envoy's {@code disable_shadow_host_suffix_append}.
         *
         * @param hostSuffix whether to append the suffix
         * @return this builder
         */
        public Builder hostSuffix(boolean hostSuffix) {
            this.hostSuffix = hostSuffix;
            return this;
        }

        /**
         * Copies only requests {@code condition} accepts, asked before sampling with the request
         * head as the client sent it. A condition that throws is logged and the request not copied.
         *
         * @param condition which requests may be copied
         * @return this builder
         */
        public Builder when(BiPredicate<HttpRequest, FlowContext> condition) {
            this.when = Objects.requireNonNull(condition, "condition");
            return this;
        }

        /**
         * The random numbers sampling draws from, called under a lock (default: {@link
         * ThreadLocalRandom}); a seeded generator makes the choice repeatable in tests.
         *
         * @param random the generator
         * @return this builder
         */
        public Builder random(RandomGenerator random) {
            this.random = Objects.requireNonNull(random, "random");
            return this;
        }

        /**
         * Creates the mirror.
         *
         * @return the configured mirror
         * @throws IllegalStateException if no target was set
         */
        public RequestMirror build() {
            if (targetHost == null) throw new IllegalStateException("mirror target not set");
            return new RequestMirror(this);
        }
    }
}

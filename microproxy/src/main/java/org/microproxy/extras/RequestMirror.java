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
import java.time.Duration;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.WeakHashMap;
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
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.LastHttpContent;
import org.microproxy.impl.HeaderChanges;
import org.microproxy.impl.HeldBytes;
import org.microproxy.impl.ProxyUtils;
import org.microproxy.impl.Withheld;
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
 * MicroProxy.bootstrap().withRequestMirror(mirror).start();
 * }</pre>
 *
 * <p>What a copy is:
 *
 * <ul>
 *   <li>The request as it leaves the filters for the server ({@link
 *       org.microproxy.HttpFilters#proxyToServerRequest}), sent over HTTP/1.1 on a connection of its
 *       own ({@code Connection: close}) to the target, in origin form ({@code GET /path
 *       HTTP/1.1}). Its {@code Host} is the request's with {@code -shadow} appended to the host
 *       name, before any port ({@code api.example.com:8443} becomes {@code
 *       api.example.com-shadow:8443}), as Envoy does; {@link Builder#hostSuffix(boolean)
 *       hostSuffix(false)} keeps it as it is. Hop-by-hop headers are not copied, nor what the proxy
 *       keeps from servers ({@link org.microproxy.HttpProxyServerBootstrap#withStrippedRequestHeaders}).
 *   <li>The copy starts when the proxy is about to contact the server, before it connects: its head
 *       goes to the mirror at once, and a request without a body is complete then, so it is
 *       copied whether or not the server can be reached.
 *   <li>The body is copied piece by piece as the proxy reads it for the server, and sent as it
 *       arrives: a known {@code Content-Length} is kept, otherwise a body is sent chunked (with its
 *       trailers). The proxy reads a request body only while it sends it to the server, so a body
 *       it never reads (the server could not be reached, or answered before the body) cannot be
 *       copied in full: that copy is dropped.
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
 * intercepted session are, one by one, decrypted: the target is plain HTTP, so their {@code
 * Cookie} and {@code Authorization} headers and bodies cross the network to the mirror in
 * cleartext. Requests answered before the proxy contacts a server (by a filter, or by the {@link
 * org.microproxy.cache.HttpCache cache}, as in Envoy, where the cache filter runs before the
 * router) are not copied. Requests that are not copied keep the proxy's fast path for their bodies
 * ({@link SelectiveFilters}); copied ones have their request bodies read piece by piece, and their
 * response bodies keep it.
 *
 * <p>Filters and scripts can decide for one request, as Envoy's per-route mirror policies do:
 * {@link #choose(FlowContext, Choice)} copies it ({@link Choice#COPY}), whatever the share and
 * condition say, does not ({@link Choice#SKIP}), or copies it to another target ({@link
 * Choice#copyTo(String)}); Starlark scripts assign {@code req.mirror}. A {@link Choice} given
 * as the exchange's per-route config ({@link FlowContext#setFilterConfig}, a script's {@code
 * filter_config}) decides the same way, after a choice made with {@code choose}; there {@link
 * Choice#share(double)} and {@link Choice#copyTo(String, double)} copy a share of the requests.
 *
 * <p>Stats ({@link StatsSource}, prefix {@code mirror}): {@code mirror.sent} (copies sent in full
 * whose response head arrived), {@code mirror.dropped} (abandoned when the buffer filled, when too
 * many copies were in flight, or when the proxy did not read the whole request body), {@code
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

    /**
     * The choices filters and scripts made for the exchanges in progress ({@link #choose}), by
     * flow: contexts are equal per connection and stream, so a mirror forgets an entry when the
     * flow's next exchange starts and when its exchange ends. Weak, so a proxy without a mirror
     * keeps none.
     */
    private static final Map<FlowContext, Choice> CHOICES = Collections.synchronizedMap(new WeakHashMap<>());

    private final Endpoint target;
    private final double percent;
    private final long bufferBytes;
    private final int maxInFlight;
    private final Duration timeout;
    private final boolean hostSuffix;
    private final BiPredicate<HttpRequest, FlowContext> when;
    private final RandomGenerator random;
    private final ReentrantLock randomLock;

    private final LongAdder sent;
    private final LongAdder dropped;
    private final LongAdder failed;
    private final AtomicInteger active;

    /** {@code of} for one proxy, which resolves its copies' targets with {@code targets}: its settings and counts. */
    private RequestMirror(RequestMirror of, TargetResolver targets) {
        target = of.target;
        percent = of.percent;
        bufferBytes = of.bufferBytes;
        maxInFlight = of.maxInFlight;
        timeout = of.timeout;
        hostSuffix = of.hostSuffix;
        when = of.when;
        random = of.random;
        randomLock = of.randomLock;
        sent = of.sent;
        dropped = of.dropped;
        failed = of.failed;
        active = of.active;
        this.targets = targets;
    }

    private RequestMirror(Builder b) {
        randomLock = new ReentrantLock();
        sent = new LongAdder();
        dropped = new LongAdder();
        failed = new LongAdder();
        active = new AtomicInteger();
        target = b.target;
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
                throw new IllegalArgumentException("mirror percentage is not a number (expected <url>[,<percent>])");
            }
        }
        if (s.isEmpty()) throw new IllegalArgumentException("mirror needs a target: <url>[,<percent>]");
        return b.target(s).build();
    }

    /** {@return the mirror's address, as {@code host:port}} */
    public String target() {
        return target.toString();
    }

    /**
     * Decides for the exchange in progress on {@code flow} whether mirrors copy its request, and
     * where to, instead of their share ({@link Builder#percent}) and condition ({@link
     * Builder#when}): Envoy's per-route mirror policy. Call it from a hook of the exchange ({@link
     * org.microproxy.HttpFilters#clientToProxyRequest}, or {@code proxyToServerRequest} of a filter
     * before the mirror), with the flow its {@link HttpFiltersSource#filterRequest} was given;
     * mirrors read it when the request leaves the filters for the server, and forget it when the
     * exchange ends. It applies to every mirror of the proxy. Starlark scripts set it with {@code
     * req.mirror}.
     *
     * @param flow the exchange's flow context
     * @param choice the choice, or null to leave the request to the exchange's per-route config
     *     ({@link FlowContext#setFilterConfig}), or without one to each mirror's share and condition
     */
    public static void choose(FlowContext flow, Choice choice) {
        Objects.requireNonNull(flow, "flow");
        if (choice == null) {
            CHOICES.remove(flow);
        } else {
            CHOICES.put(flow, choice);
        }
    }

    /**
     * {@return the choice made with {@link #choose} for the exchange in progress on {@code flow},
     * or null when none was}
     *
     * @param flow the exchange's flow context, or null
     */
    public static Choice choice(FlowContext flow) {
        return flow == null ? null : CHOICES.get(flow);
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
     * {@return copies abandoned: their buffer filled, too many were in flight, or the proxy did not
     * read the whole request body (the client went away, or the request was answered before its
     * body was read)}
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
        registry.counter(prefix + ".dropped", "Copies abandoned: buffer full, too many in flight or body not read",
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

    /**
     * {@inheritDoc}
     *
     * <p>Filters for every request but {@code CONNECT}s and upgrades, so that filters and scripts
     * may still choose to copy it ({@link #choose}); they read the request's body only when it is
     * copied.
     */
    @Override
    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
        // A choice left from the flow's previous exchange is not this one's.
        if (flowContext != null) CHOICES.remove(flowContext);
        if (HttpMethod.CONNECT.equals(originalRequest.method())
                || originalRequest.headers().contains(HttpHeaderNames.UPGRADE)) {
            return null;
        }
        return new Exchange(flowContext, accepted(originalRequest, flowContext) && sampled());
    }

    private boolean accepted(HttpRequest request, FlowContext flow) {
        if (when == null) return true;
        try {
            return when.test(request, flow);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "mirror condition failed; not copying this request", e);
            return false;
        }
    }

    /**
     * Whether {@code filters}, as {@link #filterRequest} made them, copy the request unless a
     * filter chooses otherwise. For tests.
     */
    static boolean drawn(HttpFilters filters) {
        return filters instanceof RequestMirror.Exchange exchange && exchange.drawn;
    }

    private boolean sampled() {
        return sampled(percent);
    }

    /** Whether a draw falls within {@code percent} of the requests. */
    private boolean sampled(double percent) {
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

    /**
     * The mirror's filters for one exchange: when the request leaves the filters for the server,
     * they decide whether to copy it, and then feed its copy.
     */
    private final class Exchange implements SelectiveFilters {
        private final FlowContext flow;
        /** The condition and the share chose the request (a filter's {@link Choice} comes first). */
        final boolean drawn;
        private boolean decided;
        private Copy copy;
        /** The headers of the request that is copied. */
        private HttpHeaders head;

        Exchange(FlowContext flow, boolean drawn) {
            this.flow = flow;
            this.drawn = drawn;
        }

        /** Request bodies only while a copy waits for them: other requests keep the fast path. */
        @Override
        public boolean sees(Body stream) {
            Copy c = copy;
            return stream == Body.REQUEST && c != null && !c.ended && !c.settled.get();
        }

        @Override
        public HttpResponse proxyToServerRequest(HttpObject httpObject) {
            if (!decided) {
                if (!(httpObject instanceof HttpRequest request)) return null;
                decided = true;
                // (The copy names the server that the request names: a client would get another's copied under it.)
                if (!ServerCheck.verified(request, flow)) {
                    check.keptBack(request, flow);
                    return null;
                }
                Choice choice = choice(flow);
                // The exchange's per-route config, after a choice made for the request itself.
                if (choice == null && flow != null) choice = flow.filterConfig(Choice.class).orElse(null);
                if (choice != null ? !choice.copy || !sampled(choice.percent) : !drawn) return null;
                head = request.headers();
                copy = start(request, choice != null && choice.target != null ? choice.target : target);
                // Without a body the request is whole now, whatever happens to it on the way to the server.
                if (copy != null && !(request instanceof FullHttpRequest) && copy.length == 0) copy.end(null);
            }
            Copy c = copy;
            if (c == null || c.ended) return null;
            if (httpObject instanceof HttpContent content) c.offer(content.content());
            if (httpObject instanceof LastHttpContent last) {
                // (As the server gets them: the filters before may have changed the head until now.)
                HttpHeaders trailers = last.trailingHeaders().copy();
                HeaderChanges.apply(head, trailers);
                c.end(trailers);
            }
            return null;
        }

        @Override
        public void exchangeEnded(boolean completed) {
            if (flow != null) CHOICES.remove(flow);
            Copy c = copy;
            // The proxy never read the whole body (the client left, or the request was answered
            // before it): neither can its copy have it.
            if (c != null && !c.ended) c.bodyNotRead();
        }
    }

    /** Starts copying {@code request} to {@code to}, or returns null when it cannot be copied. */
    private final ServerCheck check = new ServerCheck("mirror");

    private Copy start(HttpRequest request, Endpoint to) {
        String head;
        try {
            head = head(request, to);
        } catch (IllegalArgumentException e) {
            LOG.log(Level.DEBUG, "not mirroring " + Specs.logged(request) + ": " + e.getMessage());
            return null;
        }
        while (true) {
            int now = active.get();
            if (now >= maxInFlight) {
                dropped.increment();
                LOG.log(Level.DEBUG, "not mirroring " + Specs.logged(request) + ": " + now + " copies in flight");
                return null;
            }
            if (active.compareAndSet(now, now + 1)) break;
        }
        Copy copy = null;
        try {
            // (On this thread, whose request it is. Whatever a resolver throws is the copy's failure, not the request's.)
            TargetResolver now = targets;
            copy = new Copy(head, request.method(), bodyLength(request), to, now == null ? null : now.forThisRequest());
            Thread.ofVirtual().name("microproxy-mirror").start(copy);
        } catch (RuntimeException | OutOfMemoryError e) {
            active.decrementAndGet();
            if (copy != null) {
                copy.settle(Outcome.FAILED, e.toString());
            } else {
                failed.increment();
                LOG.log(Level.DEBUG, "not mirroring " + Specs.logged(request) + ": " + e);
            }
            return null;
        }
        return copy;
    }

    /** The copy's request line and headers, without framing headers or the closing empty line. */
    private String head(HttpRequest request, Endpoint to) {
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
        if (host == null || host.isBlank()) host = to.toString();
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
                    || connectionOptions.contains(lower) || withheld(name) || !valid(name) || !valid(h.getValue())) {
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

    /**
     * The length of the request's body as its head says: a whole request's content, a single
     * {@code Content-Length}, 0 without either framing header (an HTTP/2 or HTTP/3 request whose
     * body has no declared length reaches the filters as {@code Transfer-Encoding: chunked}), or -1
     * for a body of unknown length.
     */
    static long bodyLength(HttpRequest request) {
        if (request instanceof FullHttpRequest full) return full.content().length;
        HttpHeaders headers = request.headers();
        if (headers.contains(HttpHeaderNames.TRANSFER_ENCODING)) return -1;
        String value = headers.get(HttpHeaderNames.CONTENT_LENGTH);
        if (value == null) return 0;
        if (headers.count(HttpHeaderNames.CONTENT_LENGTH) != 1) return -1;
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
        /** The body's length as the request's head gives it ({@link #bodyLength}): -1 for chunked. */
        final long length;
        private final Endpoint to;
        /** Taken on the request's thread; null to connect as the JDK resolves the target. */
        private final TargetResolver resolver;
        private final LinkedBlockingQueue<Object> pieces = new LinkedBlockingQueue<>();
        /** Bytes queued and not yet written to the mirror. */
        private final AtomicLong buffered = new AtomicLong();
        /**
         * What the copy holds of the bodies that the proxy may hold: its own, as it outlives the exchange;
         * null for no limit but {@link #bufferBytes}.
         */
        final HeldBytes.Share held = HeldBytes.apart();
        /** Whether the outcome has been counted; a copy has exactly one. */
        final AtomicBoolean settled = new AtomicBoolean();
        private volatile Socket socket;
        private volatile ScheduledFuture<?> deadline;
        /** The head is on its way to the mirror. */
        private volatile boolean headSent;
        /** The body will never be whole: the copy is dropped, but its head still goes. */
        private volatile boolean headOnly;
        /** The request's last piece has been seen (the connection's thread only). */
        volatile boolean ended;

        Copy(String head, HttpMethod method, long length, Endpoint to, TargetResolver resolver) {
            this.head = head;
            this.method = method;
            this.length = length;
            this.to = to;
            this.resolver = resolver;
        }

        /** On the connection's thread: queues a copy of {@code content}, or abandons the copy. */
        void offer(byte[] content) {
            if (settled.get() || content.length == 0) return;
            if (buffered.addAndGet(content.length) > bufferBytes) {
                abandon("its buffer of " + bufferBytes + " bytes filled");
                return;
            }
            if (held != null && !held.offer(content.length)) {
                abandon("no room for it among the bodies held (max_held_body_bytes)");
                return;
            }
            // The array is the proxy's, and may be reused once the piece has been forwarded.
            pieces.add(content.clone());
        }

        /** On the connection's thread: the request is complete; the copy has its timeout from now. */
        void end(HttpHeaders trailers) {
            if (ended) return;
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

        /**
         * The exchange ended before the proxy read the whole request body, so the copy is dropped. Its
         * head goes to the mirror all the same, which the copy's thread may not have got to yet (a
         * server that refuses a connection does so at once): it has the copy's timeout to send it.
         */
        void bodyNotRead() {
            headOnly = true;
            if (!settle(Outcome.DROPPED, "the proxy did not read the whole request body")) return;
            if (!headSent) {
                try {
                    deadline = TIMER.schedule(this::close, timeout.toNanos(), TimeUnit.NANOSECONDS);
                    // (The thread may have sent the head, and finished, meanwhile.)
                    if (headSent) close();
                    return;
                } catch (RuntimeException e) {
                    // No timer to bound it: close it now.
                }
            }
            close();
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
                LOG.log(Level.DEBUG, "mirror copy " + logged() + " to " + to + " "
                        + outcome.name().toLowerCase(Locale.ROOT) + ": " + why);
            }
            return true;
        }

        /** The copy's method and path, for a log line. */
        private String logged() {
            int target = head.indexOf(' ') + 1;
            return head.substring(0, target) + HttpLogger.loggedUrl(head.substring(target, head.lastIndexOf(' ', head.indexOf('\r'))));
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
                if (held != null) held.close();
            }
        }

        private void send() throws IOException, InterruptedException {
            Socket s = new Socket();
            socket = s;
            if (settled.get() && !headOnly) return;
            int millis = (int) Math.min(Integer.MAX_VALUE, Math.max(1, timeout.toMillis()));
            s.connect(resolver != null ? resolver.resolve(to.host(), to.port()) : new InetSocketAddress(to.host(), to.port()),
                    millis);
            s.setSoTimeout(millis);
            OutputStream out = new BufferedOutputStream(s.getOutputStream(), 16 * 1024);
            // The head goes at once, framed as the request's head says: it does not wait for the
            // body, which the proxy reads only as it sends it to the server.
            StringBuilder framing = new StringBuilder(head);
            boolean chunked = length < 0;
            if (chunked) {
                framing.append("Transfer-Encoding: chunked\r\n");
            } else if (length > 0 || HttpMethod.POST.equals(method) || HttpMethod.PUT.equals(method)
                    || HttpMethod.PATCH.equals(method)) {
                framing.append("Content-Length: ").append(length).append("\r\n");
            }
            framing.append("Connection: close\r\n\r\n");
            out.write(framing.toString().getBytes(ISO_8859_1));
            out.flush();
            headSent = true;
            long written = 0;
            for (Object piece = next(out); ; piece = next(out)) {
                if (piece == ABORT) return;
                if (piece instanceof End end) {
                    if (length >= 0 && written != length) {
                        throw new IOException("body of " + written + " bytes, Content-Length " + length);
                    }
                    if (chunked) writeLastChunk(out, end.trailers());
                    out.flush();
                    break;
                }
                byte[] bytes = (byte[]) piece;
                written += bytes.length;
                if (length >= 0 && written > length) {
                    throw new IOException("body longer than its Content-Length " + length);
                }
                if (chunked) out.write((Integer.toHexString(bytes.length) + "\r\n").getBytes(ISO_8859_1));
                out.write(bytes);
                if (chunked) out.write(CRLF);
                buffered.addAndGet(-bytes.length);
                if (held != null) held.give(bytes.length);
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

    /**
     * How the proxy running a mirror turns a copy's target into the address to connect to, and
     * judges it ({@link org.microproxy.DestinationPolicy}): each proxy has its own ({@link
     * #resolvingWith}).
     */
    @FunctionalInterface
    public interface TargetResolver {
        /**
         * Resolves {@code host} and checks the address that is connected to.
         *
         * @param host the target's host
         * @param port the target's port
         * @return the address to connect to
         * @throws IOException if the target cannot be resolved, or its address is not allowed
         */
        java.net.InetSocketAddress resolve(String host, int port) throws IOException;

        /**
         * This resolver for the copy of the request that the calling thread serves, to be used on the
         * copy's own thread.
         *
         * @return this by default
         */
        default TargetResolver forThisRequest() {
            return this;
        }
    }

    private volatile TargetResolver targets;

    /** Whether the proxy that runs the mirror keeps the header {@code name} from servers, as it writes a request. */
    private boolean withheld(String name) {
        return targets instanceof Withheld proxy && proxy.withheld(name);
    }

    /**
     * Has copies connect to what {@code resolver} says, where no proxy runs the mirror. Without one,
     * they connect as the JDK resolves the target. A proxy uses its own ({@link #resolvingWith}).
     *
     * @param resolver the resolver, or null for none
     */
    public void resolveTargetsWith(TargetResolver resolver) {
        this.targets = resolver;
    }

    /**
     * This mirror for one proxy: with its settings, counts and bound on copies in flight, but with
     * {@code resolver} for its copies' targets. The proxy that runs the mirror calls this: its resolver,
     * and its destination policy with it, apply to the mirror's own target (which the operator
     * configured, and so needs no allowance) and to every target a filter or script chose for one
     * request ({@link Choice#copyTo}), which the whole policy judges.
     *
     * @param resolver the proxy's resolver
     * @return the mirror the proxy runs
     */
    public RequestMirror resolvingWith(TargetResolver resolver) {
        return new RequestMirror(this, Objects.requireNonNull(resolver));
    }

    /** A mirror's address: a host name or IP address (an IPv6 one without brackets) and a port. */
    private record Endpoint(String host, int port) {

        /** {@code http://host[:port]}, port 80 by default, without a path, query or credentials. */
        static Endpoint of(URI target) {
            Objects.requireNonNull(target, "target");
            if (!"http".equalsIgnoreCase(target.getScheme())) {
                throw new IllegalArgumentException("mirror target must be an http:// URL: "
                        + ProxyUtils.withoutSecrets(target.toString()));
            }
            if (target.getHost() == null || target.getHost().isEmpty()) {
                throw new IllegalArgumentException("mirror target has no host, or an invalid port: "
                        + ProxyUtils.withoutSecrets(target.toString()));
            }
            if (target.getRawUserInfo() != null || target.getRawQuery() != null || target.getRawFragment() != null
                    || (target.getRawPath() != null && !target.getRawPath().isEmpty()
                            && !target.getRawPath().equals("/"))) {
                throw new IllegalArgumentException("mirror target is a host and port only: "
                        + ProxyUtils.withoutSecrets(target.toString()));
            }
            String host = target.getHost();
            if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
            return new Endpoint(host, target.getPort() < 0 ? 80 : target.getPort());
        }

        /** {@code http://host[:port]} or {@code host:port} ({@code [v6]:port}). */
        static Endpoint parse(String target) {
            Objects.requireNonNull(target, "target");
            String t = target.strip();
            if (!t.contains("://")) {
                int colon = t.lastIndexOf(':');
                if (colon <= 0 || colon < t.lastIndexOf(']')) {
                    throw new IllegalArgumentException("mirror target needs a port, or a URL: "
                            + ProxyUtils.withoutSecrets(target));
                }
                t = "http://" + t;
            }
            return of(ProxyUtils.configuredUri("the mirror target", t));
        }

        /** {@return {@code host:port}, {@code [v6]:port} for an IPv6 address} */
        @Override
        public String toString() {
            return (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + port;
        }
    }

    /**
     * What a filter or script decided about copying one request ({@link #choose}): {@link #COPY},
     * {@link #SKIP}, or {@link #copyTo(String) copyTo(target)}.
     */
    public static final class Choice {
        /** Copy the request to each mirror's target, whatever their share and condition say. */
        public static final Choice COPY = new Choice(true, null, 100);
        /** Do not copy the request. */
        public static final Choice SKIP = new Choice(false, null, 100);

        private final boolean copy;
        /** Where to copy the request instead of each mirror's own target; null for theirs. */
        private final Endpoint target;
        /** The share of requests copied, from 0 to 100. */
        private final double percent;

        private Choice(boolean copy, Endpoint target, double percent) {
            if (!(percent >= 0 && percent <= 100)) {
                throw new IllegalArgumentException("mirror percentage must be from 0 to 100: " + percent);
            }
            this.copy = copy;
            this.target = target;
            this.percent = percent;
        }

        /**
         * Copies {@code percent} of the requests to each mirror's target, whatever their own share
         * and condition say, as Envoy's per-route mirror {@code runtime_fraction}: for a per-route
         * config, where the choice is drawn for each request it is given to.
         *
         * @param percent the share, from 0 to 100
         * @return the choice
         * @throws IllegalArgumentException if the share is outside 0 to 100
         */
        public static Choice share(double percent) {
            return new Choice(true, null, percent);
        }

        /**
         * Copies {@code percent} of the requests to {@code target}, as {@link #copyTo(String)} and
         * {@link #share(double)} together.
         *
         * @param target {@code http://host[:port]} or {@code host:port}
         * @param percent the share, from 0 to 100
         * @return the choice
         * @throws IllegalArgumentException if {@code target} is not such an address or the share is outside 0 to 100
         */
        public static Choice copyTo(String target, double percent) {
            return new Choice(true, Endpoint.parse(target), percent);
        }

        /**
         * Copies the request to {@code target} instead of each mirror's own target, whatever their
         * share and condition say, as Envoy's per-route mirror {@code cluster}.
         *
         * @param target {@code http://host[:port]} or {@code host:port}, as {@link
         *     Builder#target(String)} takes
         * @return the choice
         * @throws IllegalArgumentException if {@code target} is not such an address
         */
        public static Choice copyTo(String target) {
            return new Choice(true, Endpoint.parse(target), 100);
        }

        /** {@return whether the request is copied} */
        public boolean copies() {
            return copy;
        }

        /**
         * {@return the share of requests copied, in percent: 100 but for {@link #share} and {@link
         * #copyTo(String, double)}}
         */
        public double percent() {
            return percent;
        }

        /** {@return the target the request is copied to instead of the mirrors' own, as {@code host:port}} */
        public Optional<String> target() {
            return Optional.ofNullable(target).map(Endpoint::toString);
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Choice c && c.copy == copy && Objects.equals(c.target, target) && c.percent == percent;
        }

        @Override
        public int hashCode() {
            return Objects.hash(copy, target, percent);
        }

        @Override
        public String toString() {
            String share = percent >= 100 ? "" : " " + percent + "%";
            return !copy ? "skip" : target == null ? "copy" + share : "copy to " + target + share;
        }
    }

    /** Configures a {@link RequestMirror}. */
    public static final class Builder {
        private Endpoint target;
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
            this.target = Endpoint.of(target);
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
            this.target = Endpoint.parse(target);
            return this;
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
         * A filter's or script's {@link RequestMirror#choose choice} for a request comes before it.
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
            if (target == null) throw new IllegalStateException("mirror target not set");
            return new RequestMirror(this);
        }
    }
}

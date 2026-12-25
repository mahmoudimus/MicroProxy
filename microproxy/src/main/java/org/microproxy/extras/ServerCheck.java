package org.microproxy.extras;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import org.microproxy.FlowContext;
import org.microproxy.http.DefaultFullHttpRequest;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpRequest;

/**
 * Keeps what an addon has for a server from being sent to another. A client can open a session with a
 * server of its own by its address, and name any other in {@code Host}
 * ({@link FlowContext#isServerVerified}). A rule for a server then counts only if it matches the
 * server that the request reaches as well as the one it names: the client gets no more than it would by
 * naming its server.
 */
final class ServerCheck {

    private static final System.Logger LOG = System.getLogger(ServerCheck.class.getName());

    /** How often one addon says in the log that it kept something back. */
    static final long LOG_EVERY_NANOS = TimeUnit.MINUTES.toNanos(10);

    private final String addon;
    private final LongSupplier clock;
    private final AtomicLong keptBack = new AtomicLong();
    private final AtomicLong nextLine;

    ServerCheck(String addon) {
        this(addon, System::nanoTime);
    }

    ServerCheck(String addon, LongSupplier clock) {
        this.addon = addon;
        this.clock = clock;
        this.nextLine = new AtomicLong(clock.getAsLong());
    }

    /** Whether {@code request} goes to the server that it names. (Without a context there is no proxy that sends it.) */
    static boolean verified(HttpRequest request, FlowContext ctx) {
        return ctx == null || ctx.isServerVerified(request);
    }

    /** Whether {@code filter}, which matched {@code request}, matches it under the name of the server that it reaches, too. */
    static boolean matchesServer(FlowFilter filter, HttpRequest request, FlowContext ctx) {
        if (!filter.usesServer() || verified(request, ctx)) return true;
        String server = server(request, ctx);
        if (server == null) return false;
        return filter.matches(FlowFilter.flow(named(request, server), url(request, ctx, server), null));
    }

    private static HttpRequest named(HttpRequest request, String server) {
        HttpRequest named = request instanceof FullHttpRequest full
                ? new DefaultFullHttpRequest(full.protocolVersion(), full.method(), full.uri(), full.headers().copy(),
                        full.content())
                : new DefaultHttpRequest(request.protocolVersion(), request.method(), request.uri(), request.headers().copy());
        named.headers().set(HttpHeaderNames.HOST, server);
        return named;
    }

    /**
     * What a rule that puts something into a request does with this one.
     *
     * @param filter the rule's filter
     * @param flow the request
     */
    static Effect effect(FlowFilter filter, FlowFilter.Flow flow, FlowContext ctx) {
        FlowFilter strict = filter.forServer();
        if (verified(flow.request(), ctx)) return strict.matches(flow) ? Effect.INSERT : Effect.NONE;
        if (strict.matches(flow) && matchesServer(strict, flow.request(), ctx)) return Effect.INSERT;
        return filter.matches(flow) ? Effect.REMOVE : Effect.NONE;
    }

    /** {@link #effect}: {@code REMOVE} takes out what the rule would replace, and puts nothing there. */
    enum Effect { NONE, REMOVE, INSERT }

    /** Stands for a server that is not known: no server has this name (RFC 6761 section 6.4). */
    static final String UNKNOWN = "unknown.invalid";

    /**
     * The server that {@code request} reaches, if that is not the one it names: {@code host:port}, or
     * {@link #UNKNOWN}. Null if it is the one it names.
     */
    static String other(HttpRequest request, FlowContext ctx) {
        if (verified(request, ctx)) return null;
        return ctx.getServerAuthority(request).orElse(UNKNOWN);
    }

    /**
     * {@code request} as filters see it, under the name of the server that it reaches; null if that is the
     * one it names. For a rule that refuses: it counts if it matches the request as either.
     */
    static FlowFilter.Flow asOther(HttpRequest request, FlowContext ctx) {
        String other = other(request, ctx);
        if (other == null) return null;
        String server = other.equals(UNKNOWN) ? other : server(request, ctx);
        return FlowFilter.flow(named(request, server), url(request, ctx, server), null);
    }

    /** The URL of {@code request} with the server that it reaches; null if that is not known. */
    static String serverUrl(HttpRequest request, FlowContext ctx) {
        String server = server(request, ctx);
        return server == null ? null : url(request, ctx, server);
    }

    private static String url(HttpRequest request, FlowContext ctx, String server) {
        String url = Specs.url(request, ctx);
        int start = url.indexOf("://") + 3;
        int end = start;
        while (end < url.length() && "/?#".indexOf(url.charAt(end)) < 0) end++;
        return url.substring(0, start) + server + url.substring(end);
    }

    /** The server that {@code request} reaches, without the port that its URL's scheme has anyway; null if not known. */
    private static String server(HttpRequest request, FlowContext ctx) {
        String server = ctx.getServerAuthority(request).orElse(null);
        if (server == null) return null;
        String port = Specs.scheme(Specs.url(request, ctx)).equals("https") ? ":443" : ":80";
        return server.endsWith(port) ? server.substring(0, server.length() - port.length()) : server;
    }

    /** Says in the log, once in a while, that something of the addon's was not sent with {@code request}. */
    void keptBack(HttpRequest request, FlowContext ctx) {
        String line = line(request, ctx);
        if (line != null) LOG.log(System.Logger.Level.WARNING, line);
    }

    /** The line, if it is time for one. */
    String line(HttpRequest request, FlowContext ctx) {
        keptBack.incrementAndGet();
        long now = clock.getAsLong();
        long next = nextLine.get();
        if (now - next < 0 || !nextLine.compareAndSet(next, now + LOG_EVERY_NANOS)) return null;
        return addon + ": not applied to " + keptBack.getAndSet(0) + " request(s), last "
                + Specs.logged(request) + ", since the server was reached as "
                + HttpLogger.printable(ctx.getServerAuthority(request).orElse("an unknown one"))
                + " and not by that name: the client may have chosen another server. Clients that let the proxy look the"
                + " name up (socks5h://, CONNECT with the name) are not affected.";
    }
}

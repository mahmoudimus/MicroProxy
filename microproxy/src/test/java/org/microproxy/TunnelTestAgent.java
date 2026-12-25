package org.microproxy;

import io.github.mahmoudimus.http2.ErrorCode;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A fake reverse-tunnel agent for tests outside this package: an {@link H2TestOrigin} that serves
 * HTTP/2 on a connection the test dialed to a relay and upgraded ({@link #serve(Socket)}).
 *
 * <p>Every stream is answered {@code 200} with the body {@code <name> <method> <path>}, and its
 * {@code :authority} in the field {@code x-tunnel-authority}, so a test can tell agents apart; a
 * stream for a path that starts with {@code /hold} first waits until {@link #release()} (or 20
 * seconds), so a test can keep streams open on it. A test can also have it refuse streams ({@link
 * #refuseStreams}, or {@link #refuseStreamsAfterBody} once their body is read) or answer one with
 * {@code GOAWAY} ({@link #goAwayOnStreams}), as an agent that leaves them unprocessed, or drop its
 * connections ({@link #kill()}), or answer streams with an error status ({@link #failStreams}). The
 * request bodies it answered are kept ({@link #bodies()}), and the {@code microproxy-user} field
 * of every stream ({@link #users()}). A plain {@code CONNECT} stream (TCP through the tunnel) is
 * answered {@code 403} at once, as by an agent that allows no TCP port, or, after {@link
 * #acceptConnects()}, {@code 200} and held open until {@link #release()}.
 */
public final class TunnelTestAgent implements AutoCloseable {

    private final String name;
    private final H2TestOrigin origin;
    private final H2TestOrigin.Options options = new H2TestOrigin.Options();
    private final CountDownLatch release = new CountDownLatch(1);
    private final AtomicInteger streams = new AtomicInteger();
    private final AtomicInteger held = new AtomicInteger();
    private final AtomicInteger refuse = new AtomicInteger();
    private final AtomicInteger goAway = new AtomicInteger();
    private final AtomicInteger refuseAfterBody = new AtomicInteger();
    private final AtomicInteger fail = new AtomicInteger();
    private volatile int failStatus = 503;
    private final List<String> requests = new CopyOnWriteArrayList<>();
    private final List<String> bodies = new CopyOnWriteArrayList<>();
    private final List<String> users = new CopyOnWriteArrayList<>();
    private volatile boolean acceptConnects;

    /**
     * @param name what the agent's answers start with
     * @param maxConcurrentStreams the SETTINGS_MAX_CONCURRENT_STREAMS it advertises, or -1 for none
     */
    public TunnelTestAgent(String name, long maxConcurrentStreams) {
        this.name = name;
        if (maxConcurrentStreams >= 0) options.maxConcurrentStreams = maxConcurrentStreams;
        options.enableConnectProtocol = true;
        this.origin = new H2TestOrigin(options, this::handle);
    }

    private void handle(H2TestOrigin.Stream stream) throws Exception {
        streams.incrementAndGet();
        String path = stream.header(":path");
        String authority = stream.header(":authority");
        requests.add(stream.header(":method") + " " + authority + " " + path);
        users.add(String.valueOf(stream.header("microproxy-user")));
        if ("CONNECT".equals(stream.header(":method")) && stream.header(":protocol") == null) {
            if (!acceptConnects) {
                stream.respond(403, true);
                return;
            }
            // An open TCP tunnel, as long as release() has not been called.
            stream.respond(200, false);
            held.incrementAndGet();
            try {
                TestSupport.await(release, 20, TimeUnit.SECONDS);
            } finally {
                held.decrementAndGet();
            }
            stream.data(new byte[0], true);
            return;
        }
        if (refuse.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
            stream.reset(ErrorCode.REFUSED_STREAM);
            return;
        }
        if (goAway.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
            // Below the stream: the relay may send it again elsewhere (RFC 9113 section 6.8).
            stream.conn.goAway(Math.max(0, stream.id - 2), ErrorCode.NO_ERROR);
            return;
        }
        if (path != null && path.startsWith("/hold")) {
            held.incrementAndGet();
            try {
                TestSupport.await(release, 20, TimeUnit.SECONDS);
            } finally {
                held.decrementAndGet();
            }
        }
        String received = new String(stream.readBody(), StandardCharsets.UTF_8);
        if (refuseAfterBody.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
            // Read, but not processed: still REFUSED_STREAM (RFC 9113 section 8.7).
            stream.reset(ErrorCode.REFUSED_STREAM);
            return;
        }
        bodies.add(received);
        byte[] body = (name + " " + stream.header(":method") + " " + path).getBytes(StandardCharsets.UTF_8);
        int status = fail.getAndUpdate(n -> Math.max(0, n - 1)) > 0 ? failStatus : 200;
        stream.respond(status, false, "content-type", "text/plain", "content-length", Integer.toString(body.length),
                "x-tunnel-authority", String.valueOf(authority));
        stream.data(body, true);
    }

    /**
     * Serves HTTP/2 as the server on {@code socket}, an upgraded tunnel, on a thread of its own.
     *
     * @param socket the tunnel, past the relay's {@code 101}
     */
    public void serve(Socket socket) throws IOException {
        origin.serve(socket);
    }

    /** Answers the relay's PINGs ({@code true}, the default) or leaves them unanswered, as a hung agent. */
    public void answerPings(boolean answer) {
        options.answerPings = answer;
    }

    /** {@return the PINGs received from the relay} */
    public int pings() {
        return origin.pings.get();
    }

    /** {@return the streams received} */
    public int streams() {
        return streams.get();
    }

    /** {@return each stream received, as {@code <method> <:authority> <:path>}, in order} */
    public List<String> requests() {
        return requests;
    }

    /** {@return the request body of each stream it answered, in order} */
    public List<String> bodies() {
        return bodies;
    }

    /** {@return the {@code microproxy-user} field of each stream received, in order; {@code "null"} for none} */
    public List<String> users() {
        return users;
    }

    /**
     * Answers plain {@code CONNECT} streams {@code 200} and holds them open until {@link
     * #release()}, instead of {@code 403}.
     */
    public void acceptConnects() {
        acceptConnects = true;
    }

    /** {@return the most streams it had open at once on one connection} */
    public int maxOpenStreams() {
        return origin.maxOpenStreams.get();
    }

    /** {@return the streams it refused for going past its SETTINGS_MAX_CONCURRENT_STREAMS} */
    public int refusedOverLimit() {
        return origin.refused.get();
    }

    /** Answers the next {@code n} streams with {@code RST_STREAM} {@code REFUSED_STREAM}, unprocessed. */
    public void refuseStreams(int n) {
        refuse.set(n);
    }

    /**
     * Answers the next {@code n} streams with {@code RST_STREAM} {@code REFUSED_STREAM} once it has
     * read their whole request body, still unprocessed.
     */
    public void refuseStreamsAfterBody(int n) {
        refuseAfterBody.set(n);
    }

    /**
     * Answers the next {@code n} streams with {@code GOAWAY} whose last stream id is below theirs,
     * unprocessed; the connection then takes no new streams.
     */
    public void goAwayOnStreams(int n) {
        goAway.set(n);
    }

    /**
     * Sends SETTINGS_MAX_CONCURRENT_STREAMS {@code n} on every connection it serves: 0 pauses it,
     * as an agent whose target is unhealthy.
     */
    public void maxConcurrentStreams(long n) throws IOException {
        for (H2TestOrigin.Conn c : origin.connections) {
            c.settings(java.util.Map.of(io.github.mahmoudimus.http2.Http2Settings.MAX_CONCURRENT_STREAMS, n));
        }
    }

    /** Sends GOAWAY on every connection it serves, its streams still going: it takes no new ones. */
    public void goAway() throws IOException {
        for (H2TestOrigin.Conn c : origin.connections) c.goAway(Integer.MAX_VALUE, ErrorCode.NO_ERROR);
    }

    /** Answers the next {@code n} streams, processed, with {@code status} instead of {@code 200}. */
    public void failStreams(int n, int status) {
        failStatus = status;
        fail.set(n);
    }

    /** Whether it advertises SETTINGS_ENABLE_CONNECT_PROTOCOL (on by default); set before {@link #serve}. */
    public void extendedConnect(boolean enable) {
        options.enableConnectProtocol = enable;
    }

    /** Drops every connection it serves at once, without GOAWAY, as an agent that died; held streams stay held. */
    public void kill() throws IOException {
        origin.close();
    }

    /** {@return the {@code /hold} streams, and the accepted {@code CONNECT} ones, waiting for {@link #release()}} */
    public int held() {
        return held.get();
    }

    /** Lets every {@code /hold} stream, now and later, answer, and every accepted {@code CONNECT} stream end. */
    public void release() {
        release.countDown();
    }

    /**
     * Returns once the relay has read all that this agent has sent on every connection it serves,
     * and has nothing left to be answered: what the relay sends before a close then arrives.
     */
    public void settle() throws IOException {
        for (H2TestOrigin.Conn c : origin.connections) c.settle();
    }

    /** {@return the GOAWAYs received from the relay} */
    public int goAways() {
        return origin.goAways.get();
    }

    /** {@return whether every connection it served has closed} */
    public boolean closed() {
        return origin.connections.stream().allMatch(c -> c.transport.isClosed());
    }

    @Override
    public void close() throws IOException {
        release();
        origin.close();
    }
}

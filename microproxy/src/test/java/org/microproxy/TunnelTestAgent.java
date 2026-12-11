package org.microproxy;

import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A fake reverse-tunnel agent for tests outside this package: an {@link H2TestOrigin} that serves
 * HTTP/2 on a connection the test dialed to a relay and upgraded ({@link #serve(Socket)}).
 *
 * <p>Every stream is answered {@code 200} with the body {@code <name> <method> <path>}, so a test
 * can tell agents apart; a stream for a path that starts with {@code /hold} first waits until
 * {@link #release()} (or 20 seconds), so a test can keep streams open on it.
 */
public final class TunnelTestAgent implements AutoCloseable {

    private final String name;
    private final H2TestOrigin origin;
    private final H2TestOrigin.Options options = new H2TestOrigin.Options();
    private final CountDownLatch release = new CountDownLatch(1);
    private final AtomicInteger streams = new AtomicInteger();
    private final AtomicInteger held = new AtomicInteger();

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
        if (path != null && path.startsWith("/hold")) {
            held.incrementAndGet();
            try {
                release.await(20, TimeUnit.SECONDS);
            } finally {
                held.decrementAndGet();
            }
        }
        stream.readBody();
        byte[] body = (name + " " + stream.header(":method") + " " + path).getBytes(StandardCharsets.UTF_8);
        stream.respond(200, false, "content-type", "text/plain", "content-length", Integer.toString(body.length));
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

    /** {@return the {@code /hold} streams waiting for {@link #release()}} */
    public int held() {
        return held.get();
    }

    /** Lets every {@code /hold} stream, now and later, answer. */
    public void release() {
        release.countDown();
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

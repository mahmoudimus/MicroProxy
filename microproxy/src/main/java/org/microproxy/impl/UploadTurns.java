package org.microproxy.impl;

import java.util.concurrent.TimeUnit;

/**
 * Who is the one to go on while a request's body is relayed, the client or the server, and whether an end by the server is
 * the client's doing. A client that leaves its request unfinished must not have a healthy server ejected for everybody,
 * whoever gives up on it first.
 *
 * <p>The thread that relays the body tells of the turns; any may look. The state is one value, so nobody sees half of
 * a change.
 *
 * <p>Servers bound the time of a request's body in several ways: since its last byte, by its rate, or as a whole. The client
 * can make it pass any of these, whatever its own speed. So what is looked at is only for how long the request has been
 * unfinished. The shortest limits in common use are 5 seconds; {@link #OPEN_NANOS} is below that, and far above what a server
 * takes that breaks on each upload.
 */
final class UploadTurns {

    /** How long after its head a request that is still unfinished is what ends a server's patience. */
    static final long OPEN_NANOS = TimeUnit.SECONDS.toNanos(3);
    /** How long after such a request's end the server's may have crossed it: more than any round trip. */
    static final long CROSSED_NANOS = TimeUnit.SECONDS.toNanos(1);
    /** Those two in tests, with {@link Tls#TEST_HOOKS}. */
    static volatile long openNanos = OPEN_NANOS;
    static volatile long crossedNanos = CROSSED_NANOS;

    /**
     * @param client whether the client is the one to go on, else the server
     * @param since since when, or since when it has more to go on with ({@link System#nanoTime()})
     * @param whole whether the server was sent all of the request, then
     */
    record Turn(boolean client, long since, boolean whole) {

        /** How long it has been this one's turn. */
        long lasted(long now) {
            return now - since;
        }
    }

    private final long begun;
    private volatile Turn turn;

    /** The server was sent the request's head at {@code headSent}, and from {@code now} on it is the client's turn. */
    UploadTurns(long headSent, long now) {
        begun = headSent;
        turn = new Turn(true, now, false);
    }

    Turn now() {
        return turn;
    }

    /** The proxy waits for the client from now on. */
    void clients(long now) {
        if (!turn.client) turn = new Turn(true, now, false);
    }

    /** The client sent a piece, or the server took one, and it is the server's turn from now on. */
    void servers(long now) {
        turn = new Turn(false, now, false);
    }

    /** The server was sent the request's end. */
    void whole(long now) {
        turn = new Turn(false, now, true);
    }

    /**
     * Whether the server's end of the exchange that is seen now is put down to the client: the request is unfinished, and has
     * been for long, or was until just now.
     */
    boolean overdue(long now) {
        Turn t = turn;
        long open = Tls.TEST_HOOKS ? openNanos : OPEN_NANOS;
        return t.whole ? t.since - begun >= open && t.lasted(now) < crossed() : now - begun >= open;
    }

    /**
     * Whether a connection that ended for being idle is put down to the client: it is the one to go on, or was until just now,
     * its piece having crossed the end. A server that is there acknowledges what it is sent, which keeps the connection. One that
     * is gone does not, and looks the same if the client goes on sending. It is then not blamed for this request: other
     * requests, and new connections to it, show it.
     */
    boolean paused(long now) {
        Turn t = turn;
        return !t.whole && (t.client || t.lasted(now) < crossed());
    }

    private static long crossed() {
        return Tls.TEST_HOOKS ? crossedNanos : CROSSED_NANOS;
    }
}

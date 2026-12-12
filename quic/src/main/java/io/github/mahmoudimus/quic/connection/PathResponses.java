/*
 * Ported from quinn-proto src/connection/paths.rs (PathResponses, PathResponse) (Apache-2.0),
 * extended to preserve multiple distinct PATH_CHALLENGE tokens per path (RFC 9000 section 8.2.2).
 */
package io.github.mahmoudimus.quic.connection;

import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * The PATH_RESPONSE frames owed to the peer (RFC 9000 section 8.2.2), each for the path its
 * PATH_CHALLENGE arrived on: queued in FIFO order up to {@value #MAX_PATH_RESPONSES} entries so a
 * burst of distinct challenges on one path (for example ngtcp2 sending a fresh token in each packet
 * while validating a rebound NAT path) has every token echoed instead of overwriting earlier ones.
 * Responses for the current path ride in the next packet; responses for another path go out together
 * in a datagram of their own, no larger than three times the datagram bytes that carried them.
 *
 * <p><b>Threads.</b> Not thread-safe; owned by one connection.
 */
final class PathResponses {

    /** Bound on queued responses across all paths against challenge flooding. */
    static final int MAX_PATH_RESPONSES = 32;

    /**
     * A PATH_RESPONSE to send.
     *
     * @param packet the number of the packet that carried the PATH_CHALLENGE
     * @param token the challenge data, echoed
     * @param remote where the challenge came from
     * @param local the local address it arrived at, or null for the endpoint's default
     * @param received the anti-amplification byte credit contributed by this challenge's datagram
     *     (counted at most once per packet number on a path)
     */
    record PathResponse(long packet, long token, InetSocketAddress remote, InetSocketAddress local, int received) {

        boolean on(InetSocketAddress remote, InetSocketAddress local) {
            return this.remote.equals(remote) && Objects.equals(this.local, local);
        }
    }

    private final List<PathResponse> pending = new ArrayList<>();

    /** Queues a response in FIFO order, deduplicating identical tokens on the same path. */
    void push(long packet, long token, InetSocketAddress remote, InetSocketAddress local, int received) {
        int credit = received;
        for (int i = 0; i < pending.size(); i++) {
            PathResponse existing = pending.get(i);
            if (existing.on(remote, local)) {
                if (existing.packet() == packet) {
                    credit = 0; // multiple PATH_CHALLENGE frames in one datagram count its bytes once
                }
                if (existing.token() == token) {
                    if (credit > existing.received()) {
                        pending.set(i, new PathResponse(packet, token, remote, local, credit));
                    }
                    return;
                }
            }
        }
        if (pending.size() >= MAX_PATH_RESPONSES) {
            PathResponse evicted = pending.remove(0);
            if (evicted.received() > 0) {
                for (int i = 0; i < pending.size(); i++) {
                    PathResponse next = pending.get(i);
                    if (next.on(evicted.remote(), evicted.local()) && next.packet() == evicted.packet()
                            && next.received() == 0) {
                        pending.set(i, new PathResponse(next.packet(), next.token(), next.remote(),
                                next.local(), evicted.received()));
                        break;
                    }
                }
            }
        }
        pending.add(new PathResponse(packet, token, remote, local, credit));
    }

    /** Takes the oldest response for a path other than {@code remote} and {@code local}, or null. */
    PathResponse popOffPath(InetSocketAddress remote, InetSocketAddress local) {
        for (int i = 0; i < pending.size(); i++) {
            if (!pending.get(i).on(remote, local)) {
                return pending.remove(i);
            }
        }
        return null;
    }

    /** Takes all responses for the path of {@code remote} and {@code local} in FIFO order. */
    List<PathResponse> popAllOnPath(InetSocketAddress remote, InetSocketAddress local) {
        List<PathResponse> matched = new ArrayList<>();
        for (int i = 0; i < pending.size(); ) {
            if (pending.get(i).on(remote, local)) {
                matched.add(pending.remove(i));
            } else {
                i++;
            }
        }
        return matched;
    }

    /** Takes the oldest response for the path of {@code remote} and {@code local}, or null. */
    PathResponse popOnPath(InetSocketAddress remote, InetSocketAddress local) {
        for (int i = 0; i < pending.size(); i++) {
            if (pending.get(i).on(remote, local)) {
                return pending.remove(i);
            }
        }
        return null;
    }

    /** Whether a response for the path of {@code remote} and {@code local} is queued. */
    boolean hasOnPath(InetSocketAddress remote, InetSocketAddress local) {
        for (PathResponse r : pending) {
            if (r.on(remote, local)) {
                return true;
            }
        }
        return false;
    }

    /** Whether a response for any path other than {@code remote} and {@code local} is queued. */
    boolean hasOffPath(InetSocketAddress remote, InetSocketAddress local) {
        for (PathResponse r : pending) {
            if (!r.on(remote, local)) {
                return true;
            }
        }
        return false;
    }

    boolean isEmpty() {
        return pending.isEmpty();
    }
}

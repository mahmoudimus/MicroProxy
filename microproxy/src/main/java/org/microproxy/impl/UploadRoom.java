package org.microproxy.impl;

import io.github.mahmoudimus.quic.SendWindowBudget;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Who pays for what a connection to an HTTP/3 server keeps until it is acknowledged, beyond the little it begins with.
 * Clients share such a connection, and one that is gone may leave its window large, or full: so what an upload needed is held
 * by its client until the connection gives it back, whatever becomes of the client.
 *
 * <p>That is an account of its own ({@link DownstreamConnectionLimits#uploads}), with a client's share as for places. In
 * the one for the clients' connections a client could take the places of others, by uploads to servers of its own.
 *
 * <p>A place whose address stands for another client after a reload ({@link DownstreamConnectionLimits.Permit#judgeAgain}) does
 * not take that along: what its uploads hold counts for the client before until the connection has given all of it back, also
 * what they take in the meantime. Each part is given back to the account it was taken from, and the worst of it is a smaller or
 * larger window than the client would have: no request is refused by this account.
 */
final class UploadRoom implements SendWindowBudget {

    /** The places of the clients whose requests are open, by their streams. */
    private final Map<Long, DownstreamConnectionLimits.Permit> uploading = new ConcurrentHashMap<>();
    private final DownstreamConnectionLimits account;

    /** What a client holds, whose place this was. */
    private static final class Part {
        final DownstreamConnectionLimits.Permit permit;
        long bytes;

        Part(DownstreamConnectionLimits.Permit permit) {
            this.permit = permit;
        }
    }

    /** By the clients' places, null for nobody's; guarded by the lock of the connection, under which it asks. */
    private final Map<DownstreamConnectionLimits.Permit, Part> parts = new LinkedHashMap<>();

    UploadRoom(DownstreamConnectionLimits clients) {
        this.account = clients.uploads();
    }

    /** The request on {@code stream} is of the client with {@code place}; null for nobody's. */
    void begin(long stream, DownstreamConnectionLimits.Permit place) {
        if (place != null) uploading.put(stream, place);
    }

    void end(long stream) {
        uploading.remove(stream);
    }

    @Override
    public long hold(long stream, long held, long wanted) {
        if (account == null) return wanted;
        if (wanted <= held) return Math.min(wanted, account.windowKept(held));
        DownstreamConnectionLimits.Permit place = uploading.get(stream);
        Part part = parts.computeIfAbsent(place, p -> new Part(p != null ? p.in(account)
                : account.admit((java.net.InetAddress) null)));
        long more = part.permit.takeWindow(held, wanted - held);
        part.bytes += more;
        if (part.bytes == 0) {
            part.permit.release();
            parts.remove(place);
        }
        return held + more;
    }

    @Override
    public void give(long stream, long bytes) {
        for (var i = parts.values().iterator(); i.hasNext(); ) {
            Part part = i.next();
            long less = Math.min(bytes, part.bytes);
            bytes -= less;
            part.bytes -= less;
            if (part.bytes > 0) {
                part.permit.give(less);
            } else {
                part.permit.release();
                i.remove();
            }
        }
    }
}

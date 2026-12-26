package org.microproxy.impl;

/**
 * What the requests in progress on one HTTP/2 or HTTP/3 connection are charged to its client's memory
 * ({@link DownstreamConnectionLimits.Permit}). A client that lets no answer out (a flow-control window
 * of 0) keeps each request, its head included, for as long as the streams last: a hundred of them hold
 * 1.2 to 2 MB, and 1.8 MB more with heads of 14 KB.
 *
 * <p>The connection's own charge covers the first {@link #FREE} bytes, and what is beyond is taken in
 * pieces of {@link #PIECE}, so that few requests at a time ask nothing of what all connections share.
 * Not thread-safe: its connection's stateLock guards it.
 */
final class StreamCharge {

    static final long FREE = 32 * 1024;
    static final long PIECE = 32 * 1024;
    /**
     * What a request holds besides its head: its thread, its exchange, its connection to the server. Over HTTP/3 it covers
     * the 4 KB that the array of a HEADERS frame starts with too (Http3FrameReader.FIRST_PAYLOAD_BYTES): keep it larger.
     */
    private static final long STREAM = 12 * 1024;
    /**
     * What it holds besides while its body comes, for a second thread; or while its client takes no more of a long response,
     * for the pieces that wait at each step ({@link RelayBuffers#SMALL}, and what QUIC lets each stream have).
     */
    static final long BODY = 8 * 1024;

    private final DownstreamConnectionLimits.Permit permit;
    private long used;
    private long taken;

    /** @param permit the connection's; null for one that no limit counts, whose requests are all let in */
    StreamCharge(DownstreamConnectionLimits.Permit permit) {
        this.permit = permit;
    }

    /** {@return what a request is charged whose fields come to {@code size} bytes} Their strings take more than their bytes. */
    static long of(long size) {
        return STREAM + ofFields(size);
    }

    /** {@return what the fields alone are charged, as trailers are} */
    static long ofFields(long size) {
        return size * 3 / 2;
    }

    /** {@return what the requests are charged, the first {@link #FREE} bytes included} */
    long used() {
        return used;
    }

    /** {@return whether a request charged {@code n} has room} */
    boolean add(long n) {
        long missing = used + n - FREE - taken;
        if (missing > 0 && permit != null) {
            long more = Math.max(missing, PIECE);
            if (permit.take(more)) taken += more;
            else if (more > missing && permit.take(missing)) taken += missing;
            else return false;
        }
        used += n;
        return true;
    }

    /** A request charged {@code n} is over. */
    void remove(long n) {
        used -= n;
        long spare = taken - Math.max(0, used - FREE);
        // (One piece stays, so that a connection at the edge does not take and give with each request.)
        if (spare > 2 * PIECE) {
            permit.give(spare - PIECE);
            taken -= spare - PIECE;
        }
    }
}

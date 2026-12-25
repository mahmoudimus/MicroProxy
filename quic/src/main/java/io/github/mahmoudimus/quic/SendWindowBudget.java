package io.github.mahmoudimus.quic;

/**
 * Whom a connection asks before it buffers more outgoing data than its configuration lets it ({@link
 * QuicConnection#growSendWindow}): it holds some bytes of the budget for its streams' unacknowledged data, and some for the
 * datagrams that wait to be sent, each beside what it may have anyway. It is called with the connection locked, so it must
 * not wait, nor use the connection.
 */
public interface SendWindowBudget {

    /** Stands for datagrams where a stream is given. */
    long DATAGRAMS = -1;

    /**
     * What the connection may hold from now on: asked for more when a write finds no room, and now and then for no more than it
     * has, so that others get their share.
     *
     * @param stream the id of the stream whose data needs more; {@link #DATAGRAMS} for datagrams; 0 where no more is wanted
     * @param held what the connection holds for this now
     * @param wanted what would do
     * @return from 0 to {@code wanted}. If more than {@code held}, that is held from now on. If less, the rest is still held
     *     until {@link #give} gives it back, once enough has been acknowledged
     */
    long hold(long stream, long held, long wanted);

    /**
     * Gives back what is held. All of it has been given back once the connection has ended.
     *
     * @param stream {@link #DATAGRAMS}, or 0 for the streams
     * @param bytes how much
     */
    void give(long stream, long bytes);
}

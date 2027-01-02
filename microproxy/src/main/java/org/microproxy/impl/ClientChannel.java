package org.microproxy.impl;

import java.io.IOException;
import java.net.Socket;
import org.microproxy.http.FullHttpMessage;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/**
 * The client side of an exchange: how the request's body arrives and how the response goes back,
 * whatever the protocol between the client and the proxy.
 *
 * <p>The exchange logic in {@link ClientConnection} (filters, authentication, routing, server
 * connections and retries, the cache, failure answers, trackers and timings) talks to the client
 * only through this interface, so the same logic can serve any transport that carries requests:
 *
 * <ul>
 *   <li>{@link Http1ClientChannel}: an HTTP/1.x connection, which carries its exchanges one after
 *       another and so serves them all through one channel.
 *   <li>{@link Http2StreamChannel}: one HTTP/2 stream, one of many running at once on a
 *       connection, each on its own thread.
 *   <li>{@link Http3StreamChannel}: one HTTP/3 request stream, likewise.
 * </ul>
 *
 * <p>The methods are called in exchange order: {@link #requestBody} once the request head has been
 * read; then interim responses; then the final response's head is adapted ({@link #adaptFraming},
 * then {@link #setKeepAlive} or {@link #setUpgrade}) before the {@code proxyToClientResponse}
 * filters see it; then it is written, either at once ({@link #writeComplete}) or as a head ({@link
 * #writeHead}) followed by its body ({@link #writeContent} pieces, or {@link #writeData} bytes
 * ending with {@link #writeEnd}). Write failures surface as {@link IOException}s, which the
 * exchange logic treats as the client having gone away.
 */
interface ClientChannel {

    /** The record of the exchange in progress: its timings and upstream status, for trackers and filters. */
    ClientFlowContext flowContext();

    /** Starts the exchange's log lines: {@code [conn <id>] } for HTTP/1, {@code [conn <id> stream <s>] } for HTTP/2. */
    String logPrefix();

    /**
     * Whether this channel's exchanges run concurrently with others of the same client connection
     * (HTTP/2 streams). Such an exchange takes a server connection of its own rather than the
     * client connection's, and inherits the authentication of the session it belongs to.
     */
    boolean multiplexed();

    /**
     * Whether {@link #relay} can turn the exchange into a byte tunnel ({@code CONNECT}, {@code
     * 101 Switching Protocols}). HTTP/2 and HTTP/3 carry the tunnel inside one stream.
     */
    boolean supportsTunnels();

    /**
     * The request passed authentication, or needed none: from now on the client may be granted more
     * than one the proxy knows nothing of.
     */
    default void requestAccepted() {
    }

    /** Ends the exchange, which nothing was done for: the client may send its request again, elsewhere. */
    default void leaveUnprocessed() {
        close();
    }

    /** The extended CONNECT's {@code :protocol} (RFC 8441, RFC 9220), or null for an ordinary request / CONNECT. */
    default String tunnelProtocol() {
        return null;
    }

    /** Whether an extended WebSocket CONNECT names an HTTPS (wss) origin. */
    default boolean secureWebSocket() {
        return false;
    }

    /**
     * The exchange now uses {@code server}: a transport that sees the client cancel the exchange
     * (an HTTP/2 RST_STREAM) closes it, so the exchange stops waiting on the server.
     *
     * @throws ClientConnection.ClientFailure if the client has already cancelled the exchange
     */
    void serverConnectionInUse(ServerConnection server) throws IOException;

    /**
     * The exchange is done with {@code server}, which may be reused. Returns false if the client
     * cancelled the exchange meanwhile and its transport closed (or is closing) the connection,
     * which then must not be reused.
     */
    boolean serverConnectionDone(ServerConnection server);

    /**
     * Whether the transport ended the exchange for the client's side (its reset, an error of its
     * own, the proxy's drain timeout) and closed the server connection in use: what that one fails
     * with is not the server's doing. Also true once the exchange is over. False for HTTP/1, whose
     * exchange fails as its client's then.
     */
    default boolean cancelled() {
        return false;
    }

    /**
     * The exchange failed for its client with {@code e}: if that is the client's cancel, which the
     * transport may not have noticed otherwise yet, it has been handled as one when this returns.
     */
    default void clientFailed(IOException e) {
    }

    /**
     * Whether the proxy ended the exchange's stream, or the connection it runs on, before the client
     * did: what the exchange fails with then is not the client's leaving. Known before anything fails for it.
     */
    boolean endedByProxy();

    /**
     * A read or a write of the client's failed with {@code e}: what ends the connection from here on, the proxy's
     * close of it too, comes after the client's end ({@link #endedByProxy}), unless the proxy had ended it already.
     * If {@code e} is about what the client sent, or did not send in time, the proxy ends the connection for it.
     * (A stream of HTTP/2 or HTTP/3 knows who ended it first.)
     */
    default void clientFailing(IOException e) {}

    // ---------------------------------------------------------------------------------------
    // The request
    // ---------------------------------------------------------------------------------------

    /**
     * Starts the exchange for {@code request}, whose head the client has just sent, and returns
     * its body as it arrives.
     *
     * @throws HttpParseException if the request's framing is invalid (HTTP/1: conflicting or
     *     malformed {@code Content-Length} / {@code Transfer-Encoding}); answer with {@link #reject}
     */
    MessageBody requestBody(HttpRequest request) throws HttpParseException;

    /**
     * Whether the client wants its connection kept after {@code request}: for HTTP/1, its version
     * and {@code Connection} / {@code Proxy-Connection} fields; always for a stream of a
     * multiplexed connection.
     */
    boolean clientKeepAlive(HttpRequest request);

    /**
     * Waits until {@link System#nanoTime()} reaches {@code deadline}, unless the client goes away
     * first (then throws {@link ClientConnection.ClientFailure}). Request bytes that arrive
     * meanwhile stay buffered.
     */
    void awaitUnlessClientLeaves(long deadline) throws IOException;

    /**
     * Puts the reads of the current request's body under its exchange's {@code
     * max_stream_duration} ({@code deadline}; null for none), until its response starts: a read
     * that would wait past it fails with a {@link RequestTimeoutException#maxDuration
     * RequestTimeoutException}, so an exchange whose thread waits on a client that stopped sending
     * its body still ends at the deadline. Called on the exchange's thread before the body is read.
     */
    default void maxDurationDeadline(ReadDeadline deadline) {
    }

    /** A deadline {@code timeoutNanos} after {@code startedNanos} ({@link System#nanoTime()}). */
    record ReadDeadline(long startedNanos, long timeoutNanos) {

        /** How many nanoseconds are left at {@code now}: zero or less once it has passed. */
        long left(long now) {
            return timeoutNanos - (now - startedNanos);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Interim responses
    // ---------------------------------------------------------------------------------------

    /** Tells a client that sent {@code Expect: 100-continue} to send the body. */
    void writeContinue() throws IOException;

    /**
     * Forwards an informational (1xx, other than 101) response from the server, or drops it if
     * the client cannot receive one (HTTP/1.0).
     */
    void writeInformational(HttpResponse response) throws IOException;

    // ---------------------------------------------------------------------------------------
    // The final response's head, before proxyToClientResponse sees it
    // ---------------------------------------------------------------------------------------

    /**
     * Makes {@code response}'s head say how this transport delimits its body. For HTTP/1: a body
     * the server ends by closing its connection is re-chunked; a chunked body is de-chunked for
     * HTTP/1.0 clients, which then learn its end from the connection closing; and a chunked
     * response is labelled HTTP/1.1.
     *
     * @param streamed whether a body follows the head piece by piece (it may have one, is not a
     *     {@link FullHttpMessage}, and the connection is not switching protocols)
     * @return whether the client connection must close after the response, to end its body
     */
    boolean adaptFraming(HttpResponse response, boolean streamed);

    /**
     * Marks in {@code response} whether the client connection persists after it (HTTP/1: {@code
     * Connection: keep-alive} or {@code close}).
     */
    void setKeepAlive(HttpResponse response, boolean keepAlive);

    /** Marks {@code response} (a {@code 101}) as switching the connection to {@code upgrade}. */
    void setUpgrade(HttpResponse response, String upgrade);

    // ---------------------------------------------------------------------------------------
    // Writing the response
    // ---------------------------------------------------------------------------------------

    /**
     * Writes a response head; a {@link FullHttpMessage} is written with its body.
     *
     * @param bodyAllowed false for responses that never carry a body (to HEAD, 1xx, 204, 304, a
     *     CONNECT's 2xx)
     */
    void writeHead(HttpResponse response, boolean bodyAllowed) throws IOException;

    /**
     * Writes a response head as {@link #writeHead(HttpResponse, boolean)} does, but may leave a
     * bare head unflushed when {@code bodyFollows}: the caller has body bytes in hand and flushes
     * them, head included, before it waits for anything. On a byte stream this sends a small
     * response as one segment instead of two. Transports that frame the head on their own write
     * it as usual.
     */
    default void writeHead(HttpResponse response, boolean bodyAllowed, boolean bodyFollows) throws IOException {
        writeHead(response, bodyAllowed);
    }

    /**
     * Writes a response that has nothing more to follow: a {@link FullHttpMessage} with its body,
     * or a bare head, which is given an empty body.
     */
    void writeComplete(HttpResponse response, boolean bodyAllowed) throws IOException;

    /** Writes a body piece; a {@link org.microproxy.http.LastHttpContent} ends the body. */
    void writeContent(HttpContent content) throws IOException;

    /** Writes body bytes (the fast path for bodies no filter inspects); {@link #writeEnd} ends them. */
    void writeData(byte[] data, int off, int len) throws IOException;

    /** Sends what has been written so far. */
    void flush() throws IOException;

    /** Ends a body written with {@link #writeData}, with {@code trailers}, and flushes. */
    void writeEnd(HttpHeaders trailers) throws IOException;

    // ---------------------------------------------------------------------------------------
    // Ending
    // ---------------------------------------------------------------------------------------

    /**
     * Relays bytes both ways between the client and {@code server} until both sides are done, for
     * a {@code CONNECT} tunnel or a connection that switched protocols, parsing WebSocket frames
     * through {@code webSocket} when it is non-null, or passing the bytes through {@code tcp}'s
     * hooks when that is, and counting the bytes each way into {@code counted} (when non-null)
     * for the access log. The client connection is used up afterwards.
     */
    void relay(ServerConnection server, WebSocketRelay webSocket, TcpSession tcp, ClientFlowContext counted, String name);

    /**
     * The exchange's tunnel as a connected socket, once the response that opened it has been
     * written, so that TLS can be layered over it (an intercepted {@code CONNECT}): an HTTP/2 or
     * HTTP/3 {@code CONNECT} stream's DATA frames. Null for HTTP/1, whose connection itself turns
     * into TLS.
     */
    default Socket tunnelSocket() {
        return null;
    }

    /**
     * The exchange's stream as the client of a CONNECT-UDP flow (MASQUE, RFC 9298), whose UDP
     * payloads travel in HTTP Datagrams: an HTTP/3 stream of a forward proxy's listener, or an
     * HTTP/2 stream of a forward proxy's connection, with {@code :protocol connect-udp}; for
     * HTTP/1.1, whose exchanges the proxy tells apart by their {@code Upgrade: connect-udp}, the
     * connection. Null for every other exchange.
     */
    default UdpFlow.Client udpClient() {
        return null;
    }

    /**
     * Answers a request that cannot be served with a plain {@code status} error, then closes as
     * {@link #closeAfterResponse} does.
     */
    default void reject(HttpResponseStatus status) {
        reject(ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1, status, status.reasonPhrase()));
    }

    /** As {@link #reject(HttpResponseStatus)}, with this response. */
    void reject(FullHttpResponse response);

    /**
     * Ends the client connection (for a stream of a multiplexed connection, the stream): after a
     * response that leaves it unusable, or when the exchange is abandoned.
     */
    void close();

    /**
     * {@link #close}s after a final response that has been written in full, which the client may
     * not have read yet while it is still sending. HTTP/1 closes lingering: a TCP connection
     * closed with bytes unread, or that bytes still reach after it closed, is reset, and a reset
     * can discard the response before the client reads it. A stream of a multiplexed connection
     * just closes: its connection stays open.
     */
    default void closeAfterResponse() {
        close();
    }
}

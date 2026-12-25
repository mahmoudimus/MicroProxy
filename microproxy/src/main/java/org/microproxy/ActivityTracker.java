package org.microproxy;

import java.net.InetSocketAddress;
import javax.net.ssl.SSLSession;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;

/**
 * Observes proxy activity, e.g. for metrics or access logs. Callbacks run on the connection's
 * virtual thread and should be quick; every method has a no-op default.
 *
 * <p>Over HTTP/2 and HTTP/3 the byte callbacks run on a thread of the connection: its reader, a
 * stream's thread, or the thread that ends or settles the stream. (A count made while another
 * thread reports the same stream is reported by that thread; what a stream sent, if the answer to
 * it is read before its writer reports it, by a thread started for that; counts held until a
 * stream's user is known are reported by the thread that settles it, the received ones first.) No
 * connection or stream I/O or state lock is held while they run, and one stream's byte reports
 * are serialised. Over HTTP/2, once its user is known, what a stream sent is reported before what
 * the peer answered to it; the connection's own frames are in no such order. A stream's end
 * ({@link #flowEnded}) waits for a byte report of that stream in progress, so a byte callback
 * must never wait for the same flow's {@code flowEnded}, nor for any event of another flow of the
 * connection. A {@code CONNECT} tunnel's or session's stream is the exception: its bytes are its
 * own until the stream ends, after its {@code CONNECT}'s {@code flowEnded}, which does not wait
 * for them. A relay that writes through a stream under a lock of its own (a WebSocket's or a TCP
 * session's output) may still hold that one. Bytes a writer still holds as the connection closes
 * (a write in progress then) may be reported after {@link #clientDisconnected} or
 * {@link #serverDisconnected}.
 */
public interface ActivityTracker {

    /**
     * Called when the proxy accepts a client connection.
     *
     * @param flowContext the client connection or exchange context
     */
    default void clientConnected(FlowContext flowContext) {}

    /**
     * Called before the TLS handshake with the client starts.
     *
     * @param flowContext the client connection or exchange context
     */
    default void clientSSLHandshakeStarted(FlowContext flowContext) {}

    /**
     * Called after the TLS handshake with the client succeeds.
     *
     * @param flowContext the client connection or exchange context
     * @param sslSession the client TLS session, or {@code null} for a plaintext connection
     */
    default void clientSSLHandshakeSucceeded(FlowContext flowContext, SSLSession sslSession) {}

    /**
     * Called when a TLS handshake failed or timed out, before the failure is handled.
     *
     * @param flowContext the client's context for a handshake with the client of the TLS listener;
     *     for one with the client of an intercepted session, a {@link FullFlowContext} of it that
     *     names the server the {@code CONNECT} asked for ({@link
     *     FullFlowContext#getServerHostAndPort()}); for one with a server or a TLS chained proxy, a
     *     {@link FullFlowContext} naming it
     * @param clientSide whether the handshake was with the client
     * @param cause the handshake's error, e.g. an {@link javax.net.ssl.SSLHandshakeException} or a
     *     {@link java.net.SocketTimeoutException}
     */
    default void tlsHandshakeFailed(FlowContext flowContext, boolean clientSide, Throwable cause) {}

    /**
     * Called when the client connection closes.
     *
     * @param flowContext the client connection or exchange context
     * @param sslSession the client TLS session, or {@code null} for a plaintext connection
     */
    default void clientDisconnected(FlowContext flowContext, SSLSession sslSession) {}

    /**
     * Called after bytes are read from the client.
     *
     * <p>From an HTTP/2 or HTTP/3 client, bytes are reported against the stream they belong to,
     * with that stream's own user, or against the connection ({@code flowContext} the
     * connection's). Over HTTP/2 a stream's bytes are its HEADERS frames (with their
     * CONTINUATIONs), its DATA frames and the client's RST_STREAM for it; over HTTP/3, every byte
     * of its request stream. When each stream authenticates on its own, the connection's {@code
     * flowContext} has no user. The connection's are the rest: the preface, SETTINGS, PING, GOAWAY,
     * WINDOW_UPDATE, PRIORITY and extension frames, bytes that fail to decode as a frame, bytes
     * read after a connection error, the bytes HTTP/1 read before an h2c connection became HTTP/2,
     * and frames of a stream whose exchange has ended. A stream's bytes that arrive before its
     * user is known (its HEADERS, before authentication) are reported once it is, and every byte
     * reported against a stream is reported before its {@link #flowEnded}, but for a stream that
     * carries a tunnel or an intercepted session: its bytes are its own until the stream ends, after
     * its {@code CONNECT}'s {@code flowEnded}. In an intercepted
     * session a stream's user is the one of the {@code CONNECT} that opened the session.
     *
     * @param flowContext the client connection or exchange context
     * @param numberOfBytes the number of bytes transferred
     */
    default void bytesReceivedFromClient(FlowContext flowContext, int numberOfBytes) {}

    /**
     * Called when a request head arrives from the client.
     *
     * @param flowContext the client connection or exchange context
     * @param httpRequest the request head
     */
    default void requestReceivedFromClient(FlowContext flowContext, HttpRequest httpRequest) {}

    /**
     * Called after bytes are written to the server.
     *
     * <p>Over an HTTP/2 connection to a server, a stream's HEADERS and DATA frames are reported
     * against its exchange's server context, and the connection's own frames (SETTINGS, PING,
     * GOAWAY, WINDOW_UPDATE, the RST_STREAM the proxy sends, bytes that fail to decode) against a
     * context of the connection's: its server, no client and no user (connection id 0). A byte is
     * counted when the frame writer accepts it. An exchange's are reported before its {@link
     * #flowEnded}, and none after it.
     *
     * @param flowContext the server connection context
     * @param numberOfBytes the number of bytes transferred
     */
    default void bytesSentToServer(FullFlowContext flowContext, int numberOfBytes) {}

    /**
     * Called when a request head is sent to the server.
     *
     * @param flowContext the server connection context
     * @param httpRequest the request head
     */
    default void requestSentToServer(FullFlowContext flowContext, HttpRequest httpRequest) {}

    /**
     * Called after bytes are read from the server.
     *
     * <p>Over an HTTP/2 connection to a server, a stream's HEADERS (with their CONTINUATIONs),
     * DATA and RST_STREAM frames are reported against its exchange's server context, and the rest
     * (SETTINGS, PING, GOAWAY, WINDOW_UPDATE, extension frames, skipped ones included, and bytes
     * that fail to decode) against a context of the connection's: its server, no client and no
     * user (connection id 0).
     *
     * @param flowContext the server connection context
     * @param numberOfBytes the number of bytes transferred
     */
    default void bytesReceivedFromServer(FullFlowContext flowContext, int numberOfBytes) {}

    /**
     * Called when a response head arrives from the server.
     *
     * @param flowContext the server connection context
     * @param httpResponse the response head
     */
    default void responseReceivedFromServer(FullFlowContext flowContext, HttpResponse httpResponse) {}

    /**
     * Called after bytes are written to the client.
     *
     * <p>To an HTTP/2 or HTTP/3 client, bytes are reported against a stream or the connection as
     * {@link #bytesReceivedFromClient} says: over HTTP/2 a stream's HEADERS and DATA frames are
     * its, and SETTINGS, PING, GOAWAY, WINDOW_UPDATE, the RST_STREAM the proxy sends and the
     * extension frames a {@link org.microproxy.frames.FrameInterceptor} adds are the connection's.
     * A byte is counted when the frame writer accepts it, before it is flushed to the socket: when
     * the connection fails, the last ones counted may not have reached it.
     *
     * @param flowContext the client connection or exchange context
     * @param numberOfBytes the number of bytes transferred
     */
    default void bytesSentToClient(FlowContext flowContext, int numberOfBytes) {}

    /**
     * Called when a response head is sent to the client.
     *
     * @param flowContext the client connection or exchange context
     * @param httpResponse the response head
     */
    default void responseSentToClient(FlowContext flowContext, HttpResponse httpResponse) {}

    /**
     * Called when a response head has been sent to the client, with where the response came from.
     * The default calls {@link #responseSentToClient(FlowContext, HttpResponse)}, so override
     * one or the other. The status the server sent, if any, is {@link FlowContext#upstreamStatus()}.
     *
     * @param flowContext the client connection or exchange context
     * @param httpResponse the response head
     * @param source where the response originated
     */
    default void responseSentToClient(FlowContext flowContext, HttpResponse httpResponse, ResponseSource source) {
        responseSentToClient(flowContext, httpResponse);
    }

    /**
     * Called when the whole response to a request, body included, has been written to the client
     * (for a {@code CONNECT} or a protocol upgrade: once the response head has, before the tunnel
     * starts). {@link FlowContext#timings()} is complete then. Not called when the exchange is
     * abandoned half-way, e.g. because the server or the client failed.
     *
     * @param flowContext the client connection or exchange context
     * @param httpResponse the response head
     */
    default void responseCompleted(FlowContext flowContext, HttpResponse httpResponse) {}

    /**
     * Called once when an exchange or a flow is over, with what an access log needs to know about
     * it: an HTTP exchange whose response has been written or that was abandoned (after {@link
     * #responseCompleted}, when that was called), and a {@code CONNECT} tunnel, a SOCKS client's
     * tunnel, a WebSocket session, a TCP-hook tunnel, a CONNECT-UDP flow, or a transparent QUIC
     * flow that was relayed or intercepted stream by stream, when it closes. {@link
     * FlowRecord#context()}'s {@link FlowContext#failure()} and {@link
     * FlowContext#responseFlags()} are final then.
     *
     * @param record the finished exchange or flow
     */
    default void flowEnded(FlowRecord record) {}

    /**
     * Called when the proxy connects to a server.
     *
     * @param flowContext the server connection context
     * @param serverAddress the connected server address
     */
    default void serverConnected(FullFlowContext flowContext, InetSocketAddress serverAddress) {}

    /**
     * Called when the server connection closes.
     *
     * @param flowContext the server connection context
     * @param serverAddress the connected server address
     */
    default void serverDisconnected(FullFlowContext flowContext, InetSocketAddress serverAddress) {}

    /**
     * Called when the client connection reaches its idle timeout.
     *
     * @param flowContext the client connection or exchange context
     */
    default void connectionTimedOut(FlowContext flowContext) {}

    /**
     * Called when something failed on the client side of a flow: client I/O errors, and
     * unexpected exceptions while serving the connection (which is then closed).
     *
     * @param flowContext the client connection or exchange context
     * @param cause the failure that triggered this event
     */
    default void connectionExceptionCaught(FlowContext flowContext, Throwable cause) {}

    /**
     * Called once for each failure on the server side of a flow: a failed connection attempt
     * (unresolved name, refused or timed-out connect, failed TLS handshake, a chained proxy that
     * refused; with several chained proxies, once per proxy tried), a server that timed out or
     * answered badly, or an unexpected exception while a server connection was in use (also
     * reported to {@link #connectionExceptionCaught}, as the client connection closes too).
     * {@code serverContext} names the server or chained proxy; its remote address is {@code null}
     * when the name did not resolve. A keep-alive connection that turned out to be closed, and is
     * retried transparently, is not reported, nor is what a server does (or does not do in time) once
     * its client has left or the proxy has closed the client's connection; an attempt to connect that
     * fails then is.
     *
     * @param serverContext the server connection context
     * @param cause the failure that triggered this event
     */
    default void serverConnectionExceptionCaught(FullFlowContext serverContext, Throwable cause) {}

    /**
     * Called when the transparent QUIC listener ({@link
     * HttpProxyServerBootstrap#withTransparentQuicPort}) has decided what to do with a new client
     * flow, from its ClientHello: intercept it (its HTTP/3 requests then come as for any client),
     * or relay its datagrams to the server untouched. {@link #clientConnected} came before, with
     * the same context; {@link #clientDisconnected} comes when the flow ends.
     *
     * @param flowContext the flow's context, whose {@link FlowContext#isTransparentQuic()} is true
     * @param clientHello the ClientHello the client sent in its Initial packets
     * @param intercepted whether the proxy intercepts the flow; false when it relays it
     * @param reason why the flow is relayed (an ignored host, no HTTP/3 offered, a filter
     *     declined, ...), or {@code null} when it is intercepted
     */
    default void transparentQuicFlowDecided(FlowContext flowContext, ClientHello clientHello, boolean intercepted,
            String reason) {}
}

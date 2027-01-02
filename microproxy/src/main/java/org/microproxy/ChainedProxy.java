package org.microproxy;

import java.net.InetSocketAddress;
import javax.net.ssl.SSLContext;
import org.microproxy.http.HttpObject;

/**
 * An upstream proxy that requests are forwarded through.
 *
 * <p>One object's getters must return the same values every time they are called, and must not
 * throw: the proxy may read each of them more than once, and at different times, for one
 * connection. To route a request another way or with other credentials, a {@link
 * ChainedProxyManager} returns another object.
 */
public interface ChainedProxy extends SslContextSource {

    /** {@return the upstream proxy address} */
    InetSocketAddress getChainedProxyAddress();

    /** {@return the local address to bind when connecting, or {@code null} for any} */
    default InetSocketAddress getLocalAddress() {
        return null;
    }

    /** {@return the protocol spoken by the upstream proxy} */
    default ChainedProxyType getChainedProxyType() {
        return ChainedProxyType.HTTP;
    }

    /** {@return user name for upstream authentication (HTTP Basic or SOCKS), or {@code null}} */
    default String getUsername() {
        return null;
    }

    /** {@return the upstream authentication password, or {@code null}} */
    default String getPassword() {
        return null;
    }

    /** {@return whether the connection to the chained proxy itself uses TLS (see {@link #getSslContext})} */
    default boolean requiresEncryption() {
        return false;
    }

    /**
     * Whether this proxy's certificate has to be for the host of {@link #getChainedProxyAddress()}, if it {@linkplain
     * #requiresEncryption() uses TLS}: for its name as it is given there, whatever name or address it is looked up to,
     * or for its IP address if that is given. True by default. Anything else fails the connection before the proxy
     * gets a login or a request, and the next proxy is tried. {@link #configure} cannot change this.
     *
     * <p><b>Return false only if the {@link #getSslContext() SSLContext} trusts nothing but this proxy's own
     * certificate.</b> Otherwise whoever is between the two, with a certificate of any authority it trusts, for any
     * name, gets the login, and sees the names of the servers and the requests in clear text. The first connection to
     * such a proxy logs a security warning. An {@code SSLContext} that trusts every certificate checks no names either.
     *
     * <p>Give the address by its name ({@link InetSocketAddress#createUnresolved}). One made from an {@link
     * java.net.InetAddress} without a name has its number, until its {@code getHostName()} is called: Java then
     * keeps the name that the DNS has for the number, and the certificate has to be for that.
     *
     * @return whether the name or IP address in this proxy's certificate is checked
     */
    default boolean verifiesHostName() {
        return true;
    }

    /**
     * Whether to speak HTTP/2 to this proxy (an {@link ChainedProxyType#HTTP} one) rather than
     * HTTP/1.1: its connections are then shared, each {@code CONNECT} tunnel and each plain-HTTP
     * request a stream of one (RFC 9113 section 8.5), up to the proxy's
     * SETTINGS_MAX_CONCURRENT_STREAMS, with another connection opened when they are full. Over TLS
     * ({@link #requiresEncryption()}) {@code h2} is offered with ALPN, next to {@code http/1.1},
     * which the proxy may choose instead; over plain TCP the proxy must speak HTTP/2 with prior
     * knowledge ({@code h2c}). The connections are shared by every client, and by every chained
     * proxy with the same address, TLS, {@link #getSslContext() SSLContext} instance, credentials
     * and local address. Needs the http2-codec module on the class path, without which the proxy
     * is reached over HTTP/1.1. The default is false.
     *
     * @return whether to speak HTTP/2 to this proxy
     */
    default boolean http2() {
        return false;
    }

    @Override
    default SSLContext getSslContext() {
        return null;
    }

    /**
     * Last chance to modify each request object before it is sent to this proxy. The changes are for
     * this proxy only: a request that is sent again, which may go another way (a retry, or a kept
     * connection the proxy had closed), goes without them and without this proxy's credentials, and
     * is filtered again if it comes back to this proxy. Set a new content rather than changing the
     * bytes of the present one, which are the request's. A request whose body is streamed (a head
     * that is no {@link org.microproxy.http.FullHttpRequest}, with its body in pieces after it) must
     * keep its framing: do not change its {@code Content-Length} or {@code Transfer-Encoding}, nor
     * the size of its body.
     *
     * @param httpObject the request head or body piece
     */
    default void filterRequest(HttpObject httpObject) {}

    /**
     * Called when the upstream proxy connection succeeds. If this throws, the connection is closed, and the request goes
     * nowhere, not through the next chained proxy either.
     */
    default void connectionSucceeded() {}

    /**
     * Called when connecting fails; the proxy then tries the next chained proxy, if any. Not called
     * for an attempt that the request's own duration limit ({@link
     * ProtocolPolicy#maxStreamDuration()}) cut short, nor for one that fails when the client has
     * left already or the proxy has closed the client's connection (as it does when it stops, which
     * also ends the attempt): neither is a failure of this proxy's. So an attempt may end without
     * this call or {@link #connectionSucceeded}; count attempts with {@link
     * HttpFilters#proxyToServerConnectionFailed} instead.
     *
     * @param cause the failure that triggered this event
     */
    default void connectionFailed(Throwable cause) {}

    /**
     * Called when the upstream proxy connection closes.
     */
    default void disconnected() {}
}

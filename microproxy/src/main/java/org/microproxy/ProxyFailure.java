package org.microproxy;

import java.io.IOException;
import java.net.UnknownHostException;
import org.microproxy.http.HttpResponseStatus;

/**
 * Why the proxy has to answer a request itself instead of relaying the server's response. Each
 * failure knows the status of the proxy's default answer; {@link HttpFilters#proxyToServerFailure}
 * and a {@link FailureResponder} can answer differently.
 *
 * <p>The default answers are short plain-text bodies ({@code Bad Gateway}, {@code Gateway
 * Timeout}, ...) that never echo the request. Requests the proxy cannot parse at all (malformed
 * or oversized heads, bad chunk framing) are answered with a plain {@code 4xx} without consulting
 * filters or the responder, since there is no request to hand over.
 */
public sealed interface ProxyFailure {

    /** {@return the status of the proxy's default answer} */
    HttpResponseStatus status();

    /**
     * The server's name did not resolve (direct connections). Default {@code 502}.
     *
     * @param hostAndPort the destination host and port, or {@code null} when unavailable
     * @param cause the failure that triggered this event
     */
    record UnresolvedHost(String hostAndPort, UnknownHostException cause) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.BAD_GATEWAY;
        }
    }

    /**
     * No connection could be made to the server or any chained proxy offered for it: refused,
     * unreachable, timed out, a chained proxy whose own name did not resolve, or a chained proxy
     * that refused the {@code CONNECT} or SOCKS request.
     * With several chained proxies, {@code cause} is the last one's failure. Default {@code 502}.
     *
     * @param hostAndPort the destination host and port, or {@code null} when unavailable
     * @param cause the failure that triggered this event
     */
    record ConnectFailed(String hostAndPort, IOException cause) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.BAD_GATEWAY;
        }

        /**
         * {@return how the connection failed, as far as {@link #cause()}'s chain tells}
         *
         * @see Reason#of(Throwable)
         */
        public Reason reason() {
            return Reason.of(cause);
        }

        /**
         * {@return the status a chained HTTP proxy answered the {@code CONNECT} with ({@code 407},
         * {@code 503}, ...), empty when the failure was not such an answer}
         */
        public java.util.OptionalInt chainedProxyStatus() {
            ChainedProxyConnectException refused = Reason.chainedProxyConnect(cause);
            return refused == null ? java.util.OptionalInt.empty() : refused.status();
        }

        /**
         * How a connection attempt failed, read from the exception's cause chain: what a chained
         * HTTP proxy did with the proxy's {@code CONNECT} ({@link ChainedProxyConnectException}),
         * or anything else. {@link #code()} is the reason's snake_case name.
         */
        public enum Reason {
            /** The chained proxy answered the {@code CONNECT} with a status other than {@code 2xx} ({@link ConnectFailed#chainedProxyStatus()}). */
            CHAINED_PROXY_REFUSED,
            /** The chained proxy closed the connection before its answer to the {@code CONNECT} was complete. */
            CHAINED_PROXY_CLOSED,
            /** The connection to the chained proxy was reset (or failed otherwise) before its answer to the {@code CONNECT}. */
            CHAINED_PROXY_RESET,
            /** Anything else: the connection refused, unreachable or timed out, a name that did not resolve, ... */
            OTHER;

            /** {@return the reason's name in lower case: {@code chained_proxy_refused}, ...} */
            public String code() {
                return name().toLowerCase(java.util.Locale.ROOT);
            }

            /**
             * Classifies a failed connection attempt by its exception's cause chain.
             *
             * @param failure the attempt's exception, or null
             * @return the reason, {@link #OTHER} when none is recognized
             */
            public static Reason of(Throwable failure) {
                ChainedProxyConnectException connect = chainedProxyConnect(failure);
                if (connect == null) return OTHER;
                return switch (connect.outcome()) {
                    case REFUSED -> CHAINED_PROXY_REFUSED;
                    case CLOSED -> CHAINED_PROXY_CLOSED;
                    case RESET -> CHAINED_PROXY_RESET;
                };
            }

            static ChainedProxyConnectException chainedProxyConnect(Throwable failure) {
                for (Throwable t = failure; t != null; t = t.getCause() == t ? null : t.getCause()) {
                    if (t instanceof ChainedProxyConnectException e) return e;
                }
                return null;
            }
        }
    }

    /**
     * The TLS handshake with the server (when intercepting) or with a TLS chained proxy failed or
     * did not finish within {@link HttpProxyServerBootstrap#withTlsHandshakeTimeout} (or the
     * request's {@link HttpFilters#proxyToServerTlsHandshakeTimeout()}), e.g. because its
     * certificate is not trusted. Default {@code 502}.
     *
     * <p>Also the failure of an intercepted {@code CONNECT} whose client did not complete the TLS
     * handshake with the proxy, because it does not trust the proxy's certificate say: the
     * {@code CONNECT} was answered already, so no filter or {@link FailureResponder} is asked, and only
     * the exchange's {@link FlowRecord} shows it, with the details {@code downstream_tls_failed}
     * and without the flag {@link ResponseFlag#UPSTREAM_CONNECTION_FAILURE}.
     *
     * <p>{@code cause} is the handshake's own exception, as the JDK threw it, with its whole cause
     * chain: an {@link javax.net.ssl.SSLHandshakeException} whose causes say, for example, that the
     * certificate was revoked (a {@link java.security.cert.CertPathValidatorException} with reason
     * {@link java.security.cert.CertPathValidatorException.BasicReason#REVOKED}); a {@link
     * java.net.SocketTimeoutException} for a handshake that overran its deadline. {@link #reason()}
     * and {@link #alert()} read the chain for the common cases.
     *
     * @param hostAndPort the destination host and port, or {@code null} when unavailable
     * @param cause the failure that triggered this event
     */
    record TlsFailed(String hostAndPort, IOException cause) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.BAD_GATEWAY;
        }

        /**
         * {@return why the handshake failed, as far as {@link #cause()}'s chain tells}
         *
         * @see Reason#of(Throwable)
         */
        public Reason reason() {
            return Reason.of(cause);
        }

        /**
         * {@return the description of the TLS alert the peer ended the handshake with, as RFC 8446
         * section 6 names it ({@code "unrecognized_name"}, {@code "handshake_failure"}, ...), or
         * null when the peer sent none}
         *
         * @see Reason#alertOf(Throwable)
         */
        public String alert() {
            return Reason.alertOf(cause);
        }

        /**
         * Why a TLS handshake failed, read from the exception's cause chain: the certificate checks
         * first, then an alert from the peer, a timeout, or anything else. {@link #code()} is the
         * snake_case name the access log's {@code %UPSTREAM_TRANSPORT_FAILURE_REASON%} starts with.
         */
        public enum Reason {
            /** The certificate (or one in its chain) has expired. */
            CERTIFICATE_EXPIRED,
            /** The certificate (or one in its chain) is not valid yet. */
            CERTIFICATE_NOT_YET_VALID,
            /** The certificate was revoked: a CRL or an OCSP response said so. */
            CERTIFICATE_REVOKED,
            /** Revocation checking was required, but no CRL or OCSP response could tell. */
            REVOCATION_STATUS_UNKNOWN,
            /** The chain does not lead to a trusted anchor, or failed another validation check. */
            CERTIFICATE_UNTRUSTED,
            /** The certificate is trusted, but not valid for the host name it was checked against. */
            HOSTNAME_MISMATCH,
            /** The peer ended the handshake with an alert ({@link TlsFailed#alert()} names it). */
            ALERT_RECEIVED,
            /** The handshake did not finish within the handshake timeout. */
            TIMEOUT,
            /**
             * The connection was reset (or failed otherwise) before the proxy could send its
             * ClientHello: the handshake's first write failed ({@link
             * ClientHelloNotSentException} in the cause chain). Through a
             * chained proxy, the proxy (or the server behind it) ended the tunnel right after
             * answering the {@code CONNECT}. A connection that was only closed, not reset, still
             * takes the ClientHello, and is {@link #CLOSED_DURING_HANDSHAKE}.
             */
            CLOSED_BEFORE_CLIENT_HELLO,
            /**
             * The peer closed or reset the connection during the handshake, after the proxy's
             * ClientHello, without sending an alert: the JDK's {@code "Remote host terminated the
             * handshake"}, a {@code "Connection reset"}, an {@link java.io.EOFException}. Through a
             * chained proxy, the chained proxy and the server behind it cannot be told apart: the
             * proxy relays the server's end of the connection.
             */
            CLOSED_DURING_HANDSHAKE,
            /** Anything else: no common protocol version or cipher suite, ... */
            OTHER;

            private static final java.util.regex.Pattern ALERT = java.util.regex.Pattern.compile(
                    "(?i)received (?:fatal alert|handshake warning): ([a-z0-9_]+)");

            /** {@return the reason's name in lower case: {@code certificate_revoked}, ...} */
            public String code() {
                return name().toLowerCase(java.util.Locale.ROOT);
            }

            /**
             * Classifies a failed handshake by its exception's cause chain. A {@link
             * java.security.cert.CertPathValidatorException} with a {@link
             * java.security.cert.CertPathValidatorException.BasicReason}, a {@link
             * java.security.cert.CertificateExpiredException}, {@link
             * java.security.cert.CertificateNotYetValidException} or {@link
             * java.security.cert.CertificateRevokedException} anywhere in it says what was wrong
             * with the certificate (the innermost specific one wins); any other certificate path
             * failure means it is not trusted; a host name check that failed says so in its
             * message (the JDK's {@code "No subject alternative ... matching ..."}); and the JDK
             * reports an alert from the peer as {@code "Received fatal alert: <description>"}. A
             * timeout comes next; then a connection the peer ended without an alert: an {@link
             * java.io.EOFException}, a reset or broken pipe, or the JDK's {@code "Remote host
             * terminated the handshake"} ({@link #CLOSED_BEFORE_CLIENT_HELLO} when the ClientHello
             * could not be sent, else {@link #CLOSED_DURING_HANDSHAKE}). A socket the proxy closed
             * itself ({@code "Socket closed"}) is none of these.
             *
             * @param failure the handshake's exception, or null
             * @return the reason, {@link #OTHER} when none is recognized
             */
            public static Reason of(Throwable failure) {
                Reason certificate = null;
                boolean hostname = false;
                boolean timeout = false;
                boolean closed = false;
                boolean notSent = false;
                for (Throwable t = failure; t != null; t = t.getCause() == t ? null : t.getCause()) {
                    if (t instanceof ClientHelloNotSentException) notSent = true;
                    if (closedByPeer(t)) closed = true;
                    Reason found = certificateReason(t);
                    if (found != null && (certificate == null || certificate == CERTIFICATE_UNTRUSTED)) {
                        certificate = found;
                    }
                    String message = t.getMessage();
                    if (t instanceof java.security.cert.CertificateException && message != null
                            && (message.startsWith("No subject alternative") || message.startsWith("No name matching"))) {
                        hostname = true;
                    }
                    if (t instanceof java.net.SocketTimeoutException) timeout = true;
                }
                if (certificate != null) return certificate;
                if (hostname) return HOSTNAME_MISMATCH;
                if (alertOf(failure) != null) return ALERT_RECEIVED;
                if (timeout) return TIMEOUT;
                if (notSent) return CLOSED_BEFORE_CLIENT_HELLO;
                return closed ? CLOSED_DURING_HANDSHAKE : OTHER;
            }

            /** Whether {@code t} says the peer ended the connection: end of stream, a reset, a broken pipe. */
            private static boolean closedByPeer(Throwable t) {
                if (t instanceof java.io.EOFException) return true;
                if (!(t instanceof java.net.SocketException) && !(t instanceof javax.net.ssl.SSLException)) return false;
                String message = t.getMessage();
                if (message == null) return false;
                message = message.toLowerCase(java.util.Locale.ROOT);
                return message.contains("connection reset") || message.contains("broken pipe")
                        || message.contains("remote host terminated the handshake")
                        || message.contains("connection was aborted") || message.contains("connection aborted");
            }

            private static Reason certificateReason(Throwable t) {
                if (t instanceof java.security.cert.CertificateExpiredException) return CERTIFICATE_EXPIRED;
                if (t instanceof java.security.cert.CertificateNotYetValidException) return CERTIFICATE_NOT_YET_VALID;
                if (t instanceof java.security.cert.CertificateRevokedException) return CERTIFICATE_REVOKED;
                if (t instanceof java.security.cert.CertPathValidatorException v) {
                    if (v.getReason() instanceof java.security.cert.CertPathValidatorException.BasicReason basic) {
                        return switch (basic) {
                            case EXPIRED -> CERTIFICATE_EXPIRED;
                            case NOT_YET_VALID -> CERTIFICATE_NOT_YET_VALID;
                            case REVOKED -> CERTIFICATE_REVOKED;
                            case UNDETERMINED_REVOCATION_STATUS -> REVOCATION_STATUS_UNKNOWN;
                            default -> CERTIFICATE_UNTRUSTED;
                        };
                    }
                    return CERTIFICATE_UNTRUSTED;
                }
                if (t instanceof java.security.cert.CertPathBuilderException) return CERTIFICATE_UNTRUSTED;
                return null;
            }

            /**
             * The description of the alert the peer ended a handshake with, as the JDK reports it:
             * {@code "Received fatal alert: unrecognized_name"}, or {@code "Received handshake
             * warning: ..."} for a warning it does not accept during a handshake.
             *
             * @param failure the handshake's exception, or null
             * @return the alert's description, such as {@code "unrecognized_name"}, or null
             */
            public static String alertOf(Throwable failure) {
                for (Throwable t = failure; t != null; t = t.getCause() == t ? null : t.getCause()) {
                    if (!(t instanceof javax.net.ssl.SSLException) || t.getMessage() == null) continue;
                    java.util.regex.Matcher m = ALERT.matcher(t.getMessage());
                    if (m.find()) return m.group(1).toLowerCase(java.util.Locale.ROOT);
                }
                return null;
            }
        }
    }

    /**
     * The server did not answer within the idle timeout. Default {@code 504}.
     *
     * @param hostAndPort the destination host and port, or {@code null} when unavailable
     * @param cause the failure that triggered this event
     */
    record ServerTimeout(String hostAndPort, IOException cause) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.GATEWAY_TIMEOUT;
        }
    }

    /**
     * The server's response was malformed, or the server closed the connection or failed before
     * the response head (or a body the filters asked to buffer) was complete. Default {@code 502}.
     *
     * @param hostAndPort the destination host and port, or {@code null} when unavailable
     * @param cause the failure that triggered this event
     */
    record BadServerResponse(String hostAndPort, IOException cause) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.BAD_GATEWAY;
        }
    }

    /**
     * There is nowhere to send the request: it names no host ({@code hostAndPort} is null), or the
     * {@link ChainedProxyManager} offered no route. Default {@code 502}.
     *
     * @param hostAndPort the destination host and port, or {@code null} when unavailable
     */
    record NoRoute(String hostAndPort) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.BAD_GATEWAY;
        }
    }

    /**
     * The {@linkplain HttpProxyServerBootstrap#withSharedServerConnectionPool shared connection
     * pool} had no connection to spare within the connect timeout, or a {@linkplain
     * HttpProxyServerBootstrap#withRelay relay}'s agents stayed at their SETTINGS_MAX_CONCURRENT_STREAMS
     * ({@code tunnel:<backend>}). Or whoever knows the {@link Groups} did not say in time whether the request may reach the
     * server. Default {@code 503}.
     *
     * @param hostAndPort the destination host and port, or {@code null} when unavailable
     */
    record NoConnectionAvailable(String hostAndPort) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.SERVICE_UNAVAILABLE;
        }
    }

    /**
     * A {@linkplain HttpProxyServerBootstrap#withRelay relay} routed the request to a backend that
     * has no agent connected ({@link RelayOptions}). Default {@code 503}, response flag {@code UH}.
     *
     * @param backend the backend the request was routed to
     */
    record NoTunnelAgent(String backend) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.SERVICE_UNAVAILABLE;
        }
    }

    /**
     * {@linkplain HttpProxyServerBootstrap#withOutlierDetection Outlier detection} has ejected
     * every upstream the request could go to: the server it goes straight to, or every chained
     * proxy (and direct connection) the {@link ChainedProxyManager} offered. Answered at once,
     * with the {@code UH} response flag. Default {@code 503}.
     *
     * @param hostAndPort the destination host and port, or {@code null} when unavailable
     */
    record NoHealthyUpstream(String hostAndPort) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.SERVICE_UNAVAILABLE;
        }
    }

    /**
     * A {@linkplain HttpProxyServerBootstrap#withRelay relay}'s route named a backend that the
     * relay does not know and that has no agent connected ({@link RelayOptions#knownBackends()}):
     * a {@code <backend>.relay.example.com} host or a {@code MicroProxy-Backend} header for no
     * such backend. Default {@code 404}, response flag {@code NR}; the default answer does not
     * name the backend.
     *
     * @param backend the backend the route named, as the request gave it
     */
    record UnknownBackend(String backend) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.NOT_FOUND;
        }
    }

    /**
     * The destination is one the proxy does not connect to: its {@linkplain DestinationPolicy
     * destination policy} denies the address it resolves to (or the address it is), the host is
     * reserved for local use, or the authority is malformed or carries user information. Nothing
     * was connected to. Default {@code 403}, response flag {@code NR}; the default answer does not
     * say why. The proxy's log, its {@code destination.denied.*} stats and {@link #verdict()} do.
     *
     * @param hostAndPort the destination host and port as the proxy took it (without user
     *     information), or {@code null} when unavailable
     * @param verdict what the policy said: always a denial; its {@link DestinationPolicy.Verdict#reason()}
     *     is the reason, its {@link DestinationPolicy.Verdict#address()} the address that was judged
     *     when there was one
     */
    record DestinationDenied(String hostAndPort, DestinationPolicy.Verdict verdict) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.FORBIDDEN;
        }
    }

    /**
     * The proxy refuses the request: an origin-form request without {@link
     * HttpProxyServerBootstrap#withAllowRequestToOriginServer}, an {@code https://} request without
     * {@link HttpProxyServerBootstrap#withTlsOrigination}, a {@code CONNECT} target that is not
     * {@code host:port}, or a body that is not valid for its {@code Content-Encoding} ({@link
     * RequestDecompression}). Default {@code 400} with the body {@code "Bad Request: " + reason}.
     *
     * @param reason the reason the request was rejected
     */
    record BadRequest(String reason) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.BAD_REQUEST;
        }
    }

    /**
     * The request body is larger ({@code maxBytes}) than the filters asked to buffer, or than a compressed
     * one may become ({@link RequestDecompression}). The client
     * connection is always closed afterwards, since the rest of the body is never read. Default
     * {@code 413}.
     *
     * @param maxBytes the maximum number of body bytes
     */
    record RequestTooLarge(int maxBytes) implements ProxyFailure {
        @Override
        public HttpResponseStatus status() {
            return HttpResponseStatus.REQUEST_ENTITY_TOO_LARGE;
        }
    }
}

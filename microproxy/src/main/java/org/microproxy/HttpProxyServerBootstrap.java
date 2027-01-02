package org.microproxy;

import java.net.InetSocketAddress;
import java.time.Duration;
import org.microproxy.cache.HttpCache;
import org.microproxy.frames.FrameInterceptor;
import org.microproxy.quic.QuicFraming;
import org.microproxy.quic.QuicInterceptor;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tcp.TcpInterceptor;
import org.microproxy.udp.UdpInterceptor;

/** Configures and starts a {@link HttpProxyServer}. */
public interface HttpProxyServerBootstrap {

    /**
     * Name used for thread names and logging.
     *
     * @param name the name used for logging and thread names
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withName(String name);

    /**
     * Sets the proxy listener address.
     *
     * @param address the proxy listener address
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withAddress(InetSocketAddress address);

    /**
     * Port to listen on; 0 picks an ephemeral port.
     *
     * @param port the listening port, or zero for an ephemeral port
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withPort(int port);

    /**
     * Listen on the loopback interface only.
     *
     * <p>With false, or a {@link #withAddress} that is not loopback, anyone who can connect may use a forward proxy
     * that has no login ({@link #withProxyAuthenticator}). The launcher refuses to start such a proxy, or an agent with
     * such a listener, unless {@code --allow-open-proxy} is given. This bootstrap does not: the code that uses it
     * decides.
     *
     * @param allowLocalOnly whether to listen only on the loopback interface
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withAllowLocalOnly(boolean allowLocalOnly);

    /**
     * Serve the proxy itself over TLS (an "HTTPS proxy").
     *
     * @param sslContextSource the TLS context provider for the proxy listener
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withSslContextSource(SslContextSource sslContextSource);

    /**
     * Require client certificates on the proxy's TLS listener ({@link #withSslContextSource}), and
     * from its HTTP/3 clients ({@link #withHttp3}). They are verified as the listener's {@code
     * SSLContext} verifies its peers. A {@link org.microproxy.tls.KeyStoreSslContextSource} uses the
     * JDK's default trust store: a certificate of any public CA passes there. For a CA of your own,
     * make the context with {@link org.microproxy.tls.SslContexts#withKey}.
     *
     * <p>Over TCP, the trust manager is asked with the connection (an {@code
     * X509ExtendedTrustManager}), so the JDK's also applies {@code jdk.tls.disabledAlgorithms} to
     * the certificates. Over HTTP/3, it is asked with the chain alone, and applies {@code
     * jdk.certpath.disabledAlgorithms}.
     *
     * <p>HTTP/3 needs a context whose trust is known ({@link
     * org.microproxy.tls.SslContexts#trustManagerOf}): starting fails with another. It also fails
     * with {@link #withTransparentQuicPort}, whose clients cannot be asked for a certificate. The
     * HTTP/3 listener gives and takes no session tickets then: every connection presents its
     * certificate.
     *
     * @param authenticateSslClients whether the TLS listener requires client certificates
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withAuthenticateSslClients(boolean authenticateSslClients);

    /**
     * Requires clients to authenticate: with Basic credentials by default, or with any scheme
     * through {@link ProxyAuthenticator#authenticate(org.microproxy.http.HttpRequest, FlowContext)}.
     *
     * @param proxyAuthenticator the client authentication policy
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withProxyAuthenticator(ProxyAuthenticator proxyAuthenticator);

    /**
     * Sets the manager selecting upstream proxies.
     *
     * @param chainProxyManager the manager selecting upstream proxies
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withChainProxyManager(ChainedProxyManager chainProxyManager);

    /**
     * The chained proxy manager configured so far, or {@code null}; lets extensions wrap it.
     *
     * @return the configured chained proxy manager, or {@code null}
     */
    default ChainedProxyManager getChainProxyManager() {
        return null;
    }

    /**
     * Intercepts CONNECT tunnels with {@code mitmManager}. To decide per client connection (per
     * user, client address, ...), override its {@link FlowContext} overloads or use {@link
     * MitmManager#perConnection}.
     *
     * @param mitmManager the manager providing interception TLS contexts
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withManInTheMiddle(MitmManager mitmManager);

    /**
     * Sets the source of per-request filters.
     *
     * @param filtersSource the source of per-request filters
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withFiltersSource(HttpFiltersSource filtersSource);

    /**
     * Adds a filters source after those already configured; they run as a {@link
     * HttpFiltersChain}.
     *
     * @param filtersSource the source of per-request filters
     * @return this bootstrap
     */
    HttpProxyServerBootstrap plusFiltersSource(HttpFiltersSource filtersSource);

    /** {@return the filters source configured so far (never null)} */
    HttpFiltersSource getFiltersSource();

    /**
     * Caches responses ({@link org.microproxy.cache.HttpCache}). The cache always runs after the
     * filters sources, whichever order they were configured in.
     *
     * @param cache the HTTP cache to use
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withHttpCache(HttpCache cache);

    /**
     * Copies a share of requests to a second server and discards its replies ({@link
     * org.microproxy.extras.RequestMirror}), as Envoy's {@code request_mirror_policies}. The mirror
     * runs after the filters sources, whichever order they were configured in, and before the
     * cache, so it copies requests as they leave the filters for the server. The {@code mirror}
     * property and {@code --mirror} set it.
     *
     * @param mirror the mirror, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withRequestMirror(org.microproxy.extras.RequestMirror mirror) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support request mirroring");
    }

    /**
     * Keeps the proxy's metrics in {@code registry}: Envoy's stats ({@code http.<name>.*}, {@code
     * cluster.<name>.*}, {@code listener.<address>.*}, {@code server.*}, ...; see {@link
     * StatsRegistry}), which {@link org.microproxy.stats.StatsFormatter} renders for Prometheus and
     * {@link org.microproxy.stats.StatsdSink} pushes to statsd. The {@code http} stats are named
     * after {@link #withName the proxy's name}. {@link StatsRegistry#NOOP} (the default) turns
     * metrics off, which costs nothing.
     *
     * @param registry the registry, shared with whatever else counts into it
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withStats(StatsRegistry registry) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support metrics");
    }

    /**
     * Turns metrics on with a registry of the default settings (or keeps the one {@link #withStats}
     * gave), or off.
     *
     * @param enabled whether to keep metrics
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withMetrics(boolean enabled) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support metrics");
    }

    /** {@return the registry configured so far: {@link StatsRegistry#NOOP} without metrics} */
    default StatsRegistry getStats() {
        return StatsRegistry.NOOP;
    }

    /**
     * Traces the proxy's exchanges and flows with {@code tracer} (see {@link FlowTracer}): the
     * {@code microproxy-otel} module's OpenTelemetry tracing and OTLP export, or another. {@link
     * FlowTracer#NOOP} (the default) traces nothing, and costs nothing. The proxy closes the tracer
     * when it stops.
     *
     * @param tracer the tracer
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withTracer(FlowTracer tracer) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support tracing");
    }

    /** {@return the tracer configured so far: {@link FlowTracer#NOOP} without one} */
    default FlowTracer getTracer() {
        return FlowTracer.NOOP;
    }

    /**
     * Makes the proxy's own answers when requests fail (see {@link ProxyFailure}): unreachable or
     * misbehaving servers, timeouts, an exhausted connection pool, refused requests. Filters'
     * {@link HttpFilters#proxyToServerFailure} answers take precedence; {@code null} (the
     * default) or a responder returning {@code null} keeps the proxy's plain-text answers.
     *
     * @param responder the function creating a rejection or failure response
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withFailureResponder(FailureResponder responder);

    /**
     * Transparent proxying: forward messages without adding {@code Via} or stripping hop-by-hop
     * headers, and accept TLS connections that arrive without a {@code CONNECT}, such as ones a
     * firewall redirects to the proxy. Such a connection is routed by its {@code ClientHello}'s
     * server name (SNI) to that host's port 443 (see {@link #withTransparentTlsPort}), and is
     * intercepted or tunnelled as a {@code CONNECT} to that host would be. Java cannot read a
     * redirected connection's original destination address, so a ClientHello without SNI cannot
     * be routed: the connection is refused with a TLS {@code unrecognized_name} alert. Plain HTTP
     * is routed by its {@code Host} field when {@link #withAllowRequestToOriginServer} allows
     * origin-form requests.
     *
     * @param transparent whether to proxy transparently
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withTransparent(boolean transparent);

    /**
     * The port that TLS connections arriving without a {@code CONNECT} in {@linkplain
     * #withTransparent transparent} mode are routed to, on the host their SNI names (default 443).
     *
     * @param port the server port, 1 to 65535
     * @return this bootstrap
     * @throws IllegalArgumentException if the port is out of range
     */
    default HttpProxyServerBootstrap withTransparentTlsPort(int port) {
        if (port == 443) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support transparent TLS");
    }

    /**
     * Opens a transparent QUIC listener on UDP {@code port} (0 for any): the UDP counterpart of
     * {@linkplain #withTransparent transparent} TLS, for QUIC (HTTP/3, UDP 443) that a firewall
     * redirects to the proxy, such as {@code iptables -t nat -A PREROUTING -p udp --dport 443 -j
     * REDIRECT --to-ports <port>}. Needs transparent mode and the optional {@code quic} and {@code
     * http3-codec} modules.
     *
     * <p>Java cannot read a redirected datagram's original destination either, so each new client
     * flow (a client address and the Destination Connection ID of its Initial packets) is routed by
     * the SNI of the ClientHello in its Initial packets, which the proxy decrypts, to that host's
     * {@linkplain #withTransparentTlsPort transparent TLS port}. The rules and hooks that decide on
     * TLS decide on it too: {@linkplain #withIgnoreHosts ignored} and {@linkplain #withAllowHosts
     * allowed} hosts, {@link HttpFilters#proxyToServerAllowMitm()} and {@link
     * HttpFilters#proxyToServerAllowMitm(ClientHello)} on a {@code CONNECT} the proxy makes up, and
     * {@link MitmManager#shouldIntercept}. An intercepted client offering ALPN {@code h3} gets a
     * certificate the {@link org.microproxy.tls.CertificateAuthorityMitmManager} issues for its SNI
     * and is served HTTP/3 like any client, with its requests going to that host (over HTTP/3 with
     * {@link #withHttp3Upstream}, else over TCP). Everything else (no MITM manager, a declined or
     * ignored host, other ALPN protocols) is relayed untouched to the server as UDP, from a socket
     * per flow, until the flow is idle for {@link Http3Options#transparentRelayIdleTimeout()}.
     *
     * @param port the UDP port, 0 for any
     * @return this bootstrap
     * @throws IllegalArgumentException if the port is out of range
     * @see HttpProxyServer#getTransparentQuicAddress()
     */
    default HttpProxyServerBootstrap withTransparentQuicPort(int port) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support transparent QUIC");
    }

    /**
     * Hosts whose TLS connections are never intercepted, but tunnelled untouched, so their clients
     * see the real server's certificate (mitmproxy's {@code ignore_hosts}). Each pattern is a
     * regular expression searched for, ignoring case, in {@code host:port} names of the
     * connection: the {@code CONNECT} target and the client's SNI with that port. For example,
     * {@code example\.com} ignores {@code example.com:443} and {@code www.example.com:443}; {@code
     * ^example\.com:443$} ignores only that one. A connection whose {@code CONNECT} target matches
     * is tunnelled without waiting for its ClientHello. Replaces earlier patterns; none by default.
     * Only matters with a {@link #withManInTheMiddle MITM manager}.
     *
     * @param patterns the regular expressions
     * @return this bootstrap
     * @throws IllegalArgumentException if a pattern is not a valid regular expression
     */
    default HttpProxyServerBootstrap withIgnoreHosts(String... patterns) {
        if (patterns.length == 0) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support host rules");
    }

    /**
     * Hosts whose TLS connections are intercepted; all others are tunnelled untouched (mitmproxy's
     * {@code allow_hosts}). Patterns are matched as for {@link #withIgnoreHosts}, which still
     * applies to the allowed hosts. Replaces earlier patterns; none (everything allowed) by
     * default.
     *
     * @param patterns the regular expressions
     * @return this bootstrap
     * @throws IllegalArgumentException if a pattern is not a valid regular expression
     */
    default HttpProxyServerBootstrap withAllowHosts(String... patterns) {
        if (patterns.length == 0) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support host rules");
    }

    /**
     * Runs as a reverse proxy for one upstream server (see {@link ReverseProxyMode}); {@code null}
     * (the default) is a forward proxy.
     *
     * @param mode the upstream, or {@code null}
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withReverseProxy(ReverseProxyMode mode) {
        if (mode == null) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support reverse proxying");
    }

    /**
     * Runs as a reverse proxy for the upstream {@code spec}, such as {@code https://example.com}
     * (see {@link ReverseProxyMode#parse}).
     *
     * @param spec the upstream, {@code [scheme://]host[:port]}
     * @return this bootstrap
     * @throws IllegalArgumentException if the specification is invalid
     */
    default HttpProxyServerBootstrap withReverseProxy(String spec) {
        return withReverseProxy(ReverseProxyMode.parse(spec));
    }

    /**
     * Runs as a reverse proxy for several upstreams: each request goes to the cluster its host,
     * path and headers are routed to, and to one of the cluster's endpoints (see {@link
     * ReverseRoutes}). Instead of {@link #withReverseProxy(ReverseProxyMode)}, and not with {@link
     * #withRelay} or {@link #withAgent}: the proxy does not start with both. {@code null} (the
     * default) is none.
     *
     * @param routes the routes, or {@code null}
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withReverseRoutes(ReverseRoutes routes) {
        if (routes == null) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support reverse proxy routes");
    }

    /**
     * Serves {@linkplain Group groups} that must not reach, affect or learn about each other: each connection and
     * each request belongs to one of them, and one that is nobody's is refused. This is about who can see what, not
     * about fair shares: one group can use up the proxy's connections and memory.
     *
     * <p>This method, {@link Groups} and {@link GroupSettings} are new, and may still change in a later release.
     *
     * <p>Groups need Java 25 or later at run time, and a TLS listener. Only settings that are known to keep groups
     * apart go with them: with any other the proxy does not start, and says which it is.
     *
     * @param groups the groups; {@link Groups#fromFiles} reads them from files
     * @param direction which way they are served
     * @return this bootstrap
     * @throws IllegalStateException if this bootstrap was made from a file without groups: put them into the file
     */
    default HttpProxyServerBootstrap withGroups(Groups groups, GroupDirection direction) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support groups");
    }

    /**
     * The providers whose JSON Web Tokens the {@linkplain #withReverseRoutes routes} can ask for
     * ({@link ReverseRoutes.RouteBuilder#jwt}). With one, every route to a cluster must say which
     * it takes, or {@link ReverseRoutes.JwtRule#NONE}: the proxy does not start otherwise.
     * Default: none.
     *
     * @param providers the providers, in place of any given before
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withJwtProviders(JwtProvider... providers) {
        if (providers.length == 0) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support JWT providers");
    }

    /**
     * Whether CORS preflights go to the server without a token, on routes that need one: {@code
     * OPTIONS} requests with {@code Origin} and {@code Access-Control-Request-Method}. Browsers
     * send none with them. Default: no.
     *
     * @param bypass whether they do
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withJwtBypassCorsPreflight(boolean bypass) {
        if (!bypass) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support JWT providers");
    }

    /**
     * Runs as a relay for reverse tunnels (see {@link RelayOptions}): agents dial in and serve the
     * backends they name, and user requests are sent down their tunnels. {@code null} (the default)
     * is no relay. Starting fails as {@link RelayOptions} describes, and with {@link #withAgent}.
     *
     * @param options the relay's options, or {@code null}
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withRelay(RelayOptions options) {
        if (options == null) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support reverse tunnels");
    }

    /**
     * Runs as an agent for reverse tunnels (see {@link AgentOptions}): the proxy dials out to a
     * relay and serves the requests that come down its tunnels to one backend. {@code null} (the
     * default) is no agent. Starting fails as {@link AgentOptions} describes, and with {@link
     * #withRelay}.
     *
     * <p>The agent's server is a reverse proxy to the agent's target: every stream a relay sends
     * down a tunnel goes to that target, whatever host it names. Its listener stays, serving HTTP/2
     * with prior knowledge alone ({@link #withHttp2CleartextOnly}) and without TLS of its own, on
     * {@code 127.0.0.1} on any free port unless {@link #withPort} or {@link #withAddress} gives
     * another; HTTP/2 to TLS targets ({@link #withHttp2Upstream}) is on unless turned off.
     *
     * @param options the agent's options, or {@code null}
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withAgent(AgentOptions options) {
        if (options == null) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support reverse tunnels");
    }

    /**
     * Makes the listener a SOCKS server (mitmproxy's {@code socks5} mode): SOCKS5 (RFC 1928), and
     * SOCKS4 and 4a, with the {@code CONNECT} command only. With a {@link #withProxyAuthenticator
     * proxy authenticator}, SOCKS5 clients authenticate with a username and password (RFC 1929),
     * which the authenticator sees as {@code Proxy-Authorization: Basic}; a client without
     * credentials, SOCKS4's included, may proceed only if the authenticator accepts a request
     * without them.
     *
     * <p>Each request is served as a {@code CONNECT} to its destination would be, a {@code CONNECT}
     * that filters and trackers see but that the client never sent: routing and chained proxies,
     * the server connection, then the client's first bytes decide (see {@link
     * HttpFilters#proxyToServerAllowMitm(ClientHello)}): TLS is intercepted or tunnelled, plain HTTP
     * is served as HTTP, through the filters, even without a {@link #withManInTheMiddle MITM
     * manager}, and anything else is tunnelled. The client is answered once the server is
     * connected, with a reply code that tells why it could not be. {@link
     * FlowContext#socksVersion()} tells such clients apart. Off by default; starting fails with
     * {@link #withReverseProxy} or {@link #withSslContextSource}.
     *
     * @param socks whether the listener serves SOCKS clients only
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withSocksServer(boolean socks) {
        if (!socks) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support SOCKS clients");
    }

    /**
     * Serves SOCKS clients on the listener besides HTTP ones, told apart by their first byte: 5
     * for SOCKS5, 4 for SOCKS4 and 4a, which no HTTP request starts with. They are served as with
     * {@link #withSocksServer}, and not with a reverse proxy or a TLS listener either. Off by
     * default.
     *
     * @param detect whether to serve SOCKS clients too
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withSocksDetection(boolean detect) {
        if (!detect) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support SOCKS clients");
    }

    /**
     * In {@linkplain #withReverseProxy reverse proxy} mode, keeps the {@code Host} field the client
     * sent instead of setting it to the upstream's (mitmproxy's {@code keep_host_header}). Off by
     * default.
     *
     * @param keep whether to keep the client's {@code Host}
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withKeepHostHeader(boolean keep) {
        if (!keep) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support reverse proxying");
    }

    /**
     * Removes dot segments from request paths ({@code /a/../admin} becomes {@code /admin}), as
     * RFC 3986 section 5.2.4 and Envoy's {@code normalize_path} do, before the health check,
     * reverse-mode routing, authentication, filters and scripts see the request, so a rule on a
     * path prefix cannot be passed with {@code ..}. Escapes of characters that need none ({@code
     * %61}) are decoded, those of dots too; the
     * query is left alone; a request target that is neither origin-form, absolute-form nor {@code
     * *} is answered {@code 400}. Applies to every request but {@code CONNECT}, on HTTP/1, HTTP/2
     * and HTTP/3. Trackers' {@code requestReceivedFromClient} still sees the path as sent. On by
     * default for a reverse proxy and a relay. Off for a forward proxy, which sends on the paths of
     * others' servers as they came: decide by {@link
     * org.microproxy.http.HttpUtil#normalizedPath(org.microproxy.http.HttpRequest)} there.
     *
     * @param normalize whether to normalize request paths
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withNormalizePath(boolean normalize) {
        if (!normalize) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support path normalization");
    }

    /**
     * Merges runs of slashes in request paths ({@code //a///b} becomes {@code /a/b}), as Envoy's
     * {@code merge_slashes}, at the same point as {@link #withNormalizePath} and after it. On by
     * default for a reverse proxy and a relay, off for a forward proxy.
     *
     * @param merge whether to merge slashes
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withMergeSlashes(boolean merge) {
        if (!merge) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support path normalization");
    }

    /**
     * What to do with a request whose path holds {@code %2F} or {@code %5C} (Envoy's {@code
     * path_with_escaped_slashes_action}), before {@link #withNormalizePath}: keep it (the default
     * of a forward proxy), answer {@code 400} (that of a reverse proxy and a relay), answer {@code 307} with the unescaped path, or unescape it
     * and forward the request.
     *
     * @param action the action
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction action) {
        if (action == PathWithEscapedSlashesAction.KEEP_UNCHANGED) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support path normalization");
    }

    /**
     * Sets the maximum idle time for client and server connections.
     *
     * @param idleConnectionTimeoutInSeconds the maximum idle time in seconds
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withIdleConnectionTimeout(int idleConnectionTimeoutInSeconds);

    /**
     * Sets the maximum idle time for client and server connections.
     *
     * @param idleConnectionTimeout the maximum time a connection may remain idle
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withIdleConnectionTimeout(Duration idleConnectionTimeout);

    /**
     * Sets the maximum time for an HTTP/1 request head to arrive, from its first byte through the
     * terminating blank line. A timed-out request receives {@code 408 Request Timeout}; the
     * connection is closed. Zero disables the deadline. The default is 30 seconds. An HTTP/1
     * protocol policy may override this value with {@link Http1PolicyBuilder#requestHeadTimeout}.
     *
     * @param timeout the maximum request-head time, or zero for no deadline
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withRequestHeadTimeout(Duration timeout);

    /**
     * How many requests one client connection may carry, for every client protocol (Envoy's {@code
     * max_requests_per_connection}): after that many, HTTP/1 answers with {@code Connection:
     * close}, and HTTP/2 and HTTP/3 send GOAWAY and drain. Zero, the default, for no limit. A
     * protocol policy may override it ({@link ProtocolPolicy.Builder#maxRequestsPerConnection}).
     * The requests the connection accepted may take {@link #withDrainTimeout} more.
     *
     * @param max the most requests per client connection; zero for no limit
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withMaxRequestsPerConnection(int max) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policy limits");
    }

    /**
     * How long a client connection may live, for every client protocol (Envoy's {@code
     * max_connection_duration}); on expiry it closes gracefully once its requests in progress are
     * done, or after {@link #withDrainTimeout}. Zero, the default, for no limit. A protocol policy
     * may override it ({@link ProtocolPolicy.Builder#maxConnectionDuration}).
     *
     * @param duration the longest a client connection may live; zero for no limit
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withMaxConnectionDuration(Duration duration) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policy limits");
    }

    /**
     * How long a client connection that {@link #withMaxRequestsPerConnection} or {@link
     * #withMaxConnectionDuration} closes may keep its requests in progress, for every client protocol (Envoy's {@code drain_timeout}, default 5
     * seconds); what is still in progress then is reset or cut off, with the {@code DT} response
     * flag. Not {@link #withDrainTime}, which is about the whole proxy draining. A protocol policy
     * may override it ({@link ProtocolPolicy.Builder#drainTimeout}).
     *
     * @param timeout the drain timeout; zero does not wait for requests in progress
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withDrainTimeout(Duration timeout) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policy limits");
    }

    /**
     * How long a client may take to send a whole request, head and body, for every client protocol
     * (Envoy's {@code request_timeout}); a request still incomplete then is answered {@code 408}.
     * Zero, the default (Envoy's too), for no limit. A protocol policy may override it ({@link
     * ProtocolPolicy.Builder#requestTimeout}). See {@link ProtocolPolicy#requestTimeout()}.
     *
     * @param timeout the longest a whole request may take to arrive; zero for no limit
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withRequestTimeout(Duration timeout) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policy limits");
    }

    /**
     * How long the client of an HTTP/2 or HTTP/3 stream may leave it without sending while its
     * request body is read (Envoy's {@code stream_idle_timeout}, whose default is 5 minutes);
     * tunnels keep the idle connection timeout. Unset by default, so that streams keep the
     * connection's idle timeout ({@link #withIdleConnectionTimeout(Duration)}); zero for no
     * limit. A protocol policy ({@link
     * ProtocolPolicy.Builder#streamIdleTimeout}) and a request's filters ({@link
     * HttpFilters#streamIdleTimeout()}) may override it. See {@link
     * ProtocolPolicy#streamIdleTimeout()}.
     *
     * @param timeout the longest a stream may be idle; zero for no limit
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withStreamIdleTimeout(Duration timeout) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policy limits");
    }

    /**
     * How long a whole exchange may take, from the request's first byte to the response's last,
     * for every client protocol (Envoy's {@code max_stream_duration}). Zero, the default (Envoy's
     * too), for no limit. A protocol policy ({@link ProtocolPolicy.Builder#maxStreamDuration}) and
     * a request's filters ({@link HttpFilters#maxStreamDuration()}) may override it. An exchange
     * that takes longer is answered {@code 408}, or reset once its response has started. A {@code
     * CONNECT} or an upgrade is under it until it is answered, its tunnel is not.
     *
     * @param duration the longest an exchange may take; zero for no limit
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withMaxStreamDuration(Duration duration) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policy limits");
    }

    /**
     * How many header fields a request head may have, for every client protocol (Envoy's {@code
     * max_headers_count}); more are answered {@code 431}, and a server's response with more {@code
     * 502}. The default is 100, as Envoy's (none with {@link #withLittleProxyCompatibility()} for
     * HTTP/1 clients); zero for no limit. A protocol policy may override it ({@link
     * ProtocolPolicy.Builder#maxHeadersCount}); HTTP/1's value is the one servers' responses are
     * held to.
     *
     * @param max the most header fields per request head; zero for no limit
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withMaxHeadersCount(int max) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policy limits");
    }

    /**
     * The largest request head, in KiB from 1 to 8192, for every client protocol (Envoy's {@code
     * max_request_headers_kb}, whose default is 60); a larger head is answered {@code 431}. Unset
     * by default, so that {@link #withMaxHeaderSize}, {@link Http2Options#maxHeaderListSize()} and
     * {@link Http3Options#maxFieldSectionSize()} keep applying; when set, it replaces their
     * defaults, while those set explicitly still win for their protocol. A protocol policy may
     * override it ({@link ProtocolPolicy.Builder#maxRequestHeadersKb}).
     *
     * @param kib the largest request head in KiB, from 1 to 8192
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withMaxRequestHeadersKb(int kib) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policy limits");
    }

    /**
     * What the proxy does with request headers whose names contain an underscore, for every client
     * protocol (Envoy's {@code headers_with_underscores_action}): {@link
     * HeadersWithUnderscoresAction#ALLOW}, {@link HeadersWithUnderscoresAction#DROP_HEADER} (the
     * default of a reverse proxy and a relay; any other proxy allows them) or {@link
     * HeadersWithUnderscoresAction#REJECT_REQUEST}. A protocol policy may override it ({@link
     * ProtocolPolicy.Builder#headersWithUnderscoresAction}).
     *
     * @param action what is done with such headers
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction action) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policy limits");
    }

    /**
     * Connect timeout for outbound connections in milliseconds. Default: 40 seconds. A request waits
     * as long again, at most, for a connected server to let it have an HTTP/2 or HTTP/3 stream:
     * for the server's SETTINGS over HTTP/2, and for one of its streams to be free over HTTP/3.
     *
     * @param connectTimeoutMs the outbound connect timeout in milliseconds; zero uses the system
     *     default, and the default of 40 seconds for the wait for a stream
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withConnectTimeout(int connectTimeoutMs);

    /**
     * Whether the proxy tries the other addresses of a server's or chained proxy's name when one does
     * not connect, or not within {@link #withHappyEyeballsDelay}, as RFC 8305 (Happy Eyeballs)
     * says: IPv4 and IPv6 addresses in turn, the resolver's first at the front ({@link
     * HostResolver#resolveAll}), at most four. On by default. The {@linkplain #withConnectTimeout
     * connect timeout} is for all of them together, and they are one connection attempt to retries,
     * circuit breakers, filters and stats. Off, only the first address is tried.
     *
     * @param enabled whether other addresses are tried
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHappyEyeballs(boolean enabled) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support Happy Eyeballs");
    }

    /**
     * How long an address has to connect before the next one is tried beside it ({@link
     * #withHappyEyeballs}); 250 ms by default, as RFC 8305 recommends.
     *
     * @param delay the delay, at least 10 ms
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHappyEyeballsDelay(Duration delay) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support Happy Eyeballs");
    }

    /**
     * Sets {@code SO_RCVBUF} on the connections to origin servers and chained proxies, before they
     * connect so that the TCP window scale is negotiated for it. Once the proxy stops reading
     * because a client is slow, the server keeps sending until this buffer and its own send buffer
     * are full: this is the largest share of the kernel memory a slow client holds. Zero, the
     * default, leaves the size to the operating system, whose autotuning a fixed size turns off
     * for the socket: a connection then carries at most the buffer per round trip.
     *
     * @param bytes the buffer size in bytes, or zero for the operating system's choice
     * @return this bootstrap
     * @throws IllegalArgumentException if {@code bytes} is negative
     */
    HttpProxyServerBootstrap withUpstreamReceiveBufferSize(int bytes);

    /**
     * Sets {@code SO_SNDBUF} on the connections to origin servers and chained proxies: what the
     * proxy has written of a request body that the server has not read yet. Zero, the default,
     * leaves the size to the operating system.
     *
     * @param bytes the buffer size in bytes, or zero for the operating system's choice
     * @return this bootstrap
     * @throws IllegalArgumentException if {@code bytes} is negative
     */
    HttpProxyServerBootstrap withUpstreamSendBufferSize(int bytes);

    /**
     * Sets {@code SO_SNDBUF} on accepted client connections: what the proxy has written of a
     * response that the client has not read yet. Zero, the default, leaves the size to the
     * operating system, whose autotuning a fixed size turns off for the socket.
     *
     * @param bytes the buffer size in bytes, or zero for the operating system's choice
     * @return this bootstrap
     * @throws IllegalArgumentException if {@code bytes} is negative
     */
    HttpProxyServerBootstrap withClientSendBufferSize(int bytes);

    /**
     * Sets {@code SO_RCVBUF} on accepted client connections, on the listening socket before it
     * binds so that the TCP window scale is negotiated for it: what a slow upload leaves unread in
     * the kernel. Zero, the default, leaves the size to the operating system.
     *
     * @param bytes the buffer size in bytes, or zero for the operating system's choice
     * @return this bootstrap
     * @throws IllegalArgumentException if {@code bytes} is negative
     */
    HttpProxyServerBootstrap withClientReceiveBufferSize(int bytes);

    /**
     * Keeps connections and the buffers of their sockets within the memory limit of the process, a container's or a
     * service's, whatever clients do: off by default. The kernel counts those buffers against that limit, and ends the
     * process that passes it.
     *
     * <p>Each buffer then gets a fixed size of 256 KB, as Linux counts them, and there are as many connections as fit beside
     * the heap with all buffers full. So there are far fewer than without this, idle ones among them, and one connection
     * is slower to clients far away. What was set by hand stands, each by itself: the sizes, {@link
     * #withGlobalDownstreamMaxConnections} and {@link #withMaxConnectionsPerClient}. Without a memory limit nothing changes.
     * The proxy says at its start what it chose, by the memory it has then, or warns if that is too little.
     *
     * <p>A server and its clones share what there is. So this, the sizes and the limits are set on the first one: a clone that
     * has others of its own does not start. Two servers that are no clones each take all of it: set it for one server of a process
     * only. An agent ({@link #withAgent}) does not start with it, as nothing limits its connections,
     * and a relay with agents not together with {@link #withGlobalDownstreamMaxConnections}. Not counted are the
     * connections to the admin and stats listeners, which others should not reach, and the proxy's own for health checks,
     * DNS over TCP, a mirror and external authorization.
     *
     * @param fit whether to
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withFitMemoryLimit(boolean fit) {
        throw new UnsupportedOperationException();
    }

    /**
     * The longest a TLS handshake may take, with clients, over QUIC too, and with servers (default 10
     * seconds; zero for no limit). The idle timeout alone does not bound it, since it restarts with every
     * byte received.
     *
     * @param timeout the maximum TLS handshake duration
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withTlsHandshakeTimeout(Duration timeout);

    /**
     * The TLS versions allowed on every TLS socket the proxy creates: its TLS listener ({@link
     * #withSslContextSource}), both sides of an intercepted session, and connections to TLS chained
     * proxies. Default {@code TLSv1.3} and {@code TLSv1.2}. Each socket enables those of them that
     * its {@link javax.net.ssl.SSLContext} supports; if it supports none, the handshake fails with
     * an error naming both lists. The protocols are set right after the socket is created, before
     * {@link SslContextSource#configure}, {@link MitmManager#configureServerSocket(javax.net.ssl.SSLSocket,
     * FlowContext)} or {@link ChainedProxy#configure} run, so a hook that sets its own protocols
     * wins. No protocols leaves every context's own defaults; the JDK's {@code
     * jdk.tls.disabledAlgorithms} applies either way.
     *
     * @param protocols the enabled TLS protocol names, such as {@code TLSv1.3}
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withTlsProtocols(String... protocols) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support TLS protocol pinning");
    }

    /**
     * Whether a TLS handshake with a server that ends with the server's fatal {@code
     * unrecognized_name} alert (RFC 6066 section 3, RFC 8446 section 6.2), its answer to a server
     * name (SNI) it does not recognize, is tried once more on a new connection, without SNI. Some
     * misconfigured servers answer so for names they do serve; the JDK's {@code
     * HttpsURLConnection} once retried the same way, and LittleProxy forks copied it.
     *
     * <p>Only the SNI extension is left out: the retry offers the same versions and ALPN
     * protocols, and the certificate is validated with the same trust and checked against the
     * same host name as the first attempt's. SNI authenticates nothing, so leaving it out weakens
     * no check; the server may present another (default) certificate, which must then pass the
     * same checks. The retry is logged, and counted in the cluster's {@code
     * ssl.retry_without_sni}; a retry that fails too fails the request as the first attempt
     * would have. Each new connection to such a server pays the extra handshake: nothing is
     * remembered about the server. It applies to servers (intercepted sessions, TLS origination,
     * a reverse proxy's {@code https://} upstream), not to TLS chained proxies, and not to HTTP/3.
     *
     * <p>Off by default, so that a server that rejects its name fails visibly, as it does for
     * browsers and the JDK's {@code HttpClient}, and the proxy never sends a ClientHello other
     * than the one asked for; on by default for HTTP/1 clients with {@link
     * #withLittleProxyCompatibility(boolean)}. This sets the field for every client protocol
     * ({@link #onAllProtocols}, {@link ProtocolPolicy#tlsRetryWithoutSni()}), where it wins over
     * that preset; a protocol's own policy ({@link #onHttp1}, ...) wins over it.
     *
     * @param retry whether to retry without SNI after an {@code unrecognized_name} alert
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withTlsRetryWithoutSni(boolean retry) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support retrying TLS without SNI");
    }

    /**
     * Sets fields of the {@link ProtocolPolicy} of every client protocol: below each protocol's
     * own ({@link #onHttp1}, {@link #onHttp2}, {@link #onHttp3}), above the protocols' defaults.
     * Calls add up: a later one overwrites only the fields it sets. The bootstrap's setters for
     * those fields ({@link #withTlsRetryWithoutSni}) set them here too.
     *
     * <pre>{@code
     * bootstrap.onAllProtocols(p -> p.tlsRetryWithoutSni(true));
     * }</pre>
     *
     * @param policy sets fields on the builder it is given
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap onAllProtocols(java.util.function.Consumer<ProtocolPolicy.Builder> policy) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policies");
    }

    /**
     * Sets fields of the {@link ProtocolPolicy} of HTTP/1.x clients, which win over those set for
     * every protocol ({@link #onAllProtocols}) and over HTTP/1's defaults. The builder also takes
     * the fields only HTTP/1 has ({@link Http1PolicyBuilder#allowChunkedLength}). Calls add up:
     * a later one overwrites only the fields it sets.
     *
     * <pre>{@code
     * bootstrap.onHttp1(p -> p.preset(ProtocolPolicy.littleProxy()).filterConnectAnswer(true));
     * }</pre>
     *
     * @param policy sets fields on the builder it is given
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap onHttp1(java.util.function.Consumer<Http1PolicyBuilder> policy) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policies");
    }

    /**
     * Sets fields of the {@link ProtocolPolicy} of HTTP/2 clients (h2 and h2c), which win over
     * those set for every protocol ({@link #onAllProtocols}). Calls add up.
     *
     * @param policy sets fields on the builder it is given
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap onHttp2(java.util.function.Consumer<ProtocolPolicy.Builder> policy) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policies");
    }

    /**
     * Sets fields of the {@link ProtocolPolicy} of HTTP/3 clients (the HTTP/3 listener,
     * transparent QUIC, QUIC inside CONNECT-UDP flows), which win over those set for every
     * protocol ({@link #onAllProtocols}). Calls add up.
     *
     * @param policy sets fields on the builder it is given
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap onHttp3(java.util.function.Consumer<ProtocolPolicy.Builder> policy) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support protocol policies");
    }

    /**
     * Makes {@link ProtocolPolicy#littleProxy()} the defaults of HTTP/1.x clients' policy, so that
     * the proxy behaves like LittleProxy where MicroProxy deliberately differs, for filters that
     * depend on it. LittleProxy only ever spoke HTTP/1.x: HTTP/2 and HTTP/3 clients keep
     * MicroProxy's defaults unless their own policies say otherwise ({@link #onHttp2}, {@link
     * #onHttp3}). Every field set explicitly, for HTTP/1 ({@link #onHttp1}) or for all protocols
     * ({@link #onAllProtocols}, {@link #withTlsRetryWithoutSni}), wins over the preset. The fields
     * and their LittleProxy sources are listed at {@link ProtocolPolicy#littleProxy()}:
     *
     * <ul>
     *   <li>the server is resolved before {@link HttpFilters#proxyToServerRequest}, and a name
     *       that does not resolve gets {@code 502} without that hook being called;
     *   <li>the {@code 200 Connection established} answer to a client's {@code CONNECT} is
     *       written without going through {@link HttpFilters#serverToProxyResponse} and {@link
     *       HttpFilters#proxyToClientResponse}; trackers are still told ({@link
     *       ActivityTracker#responseSentToClient}), and {@link HttpFilters#proxyToClientResponseSent}
     *       and {@link HttpFilters#exchangeEnded} still run;
     *   <li>plain HTTP sent after a {@code CONNECT} that could be intercepted is relayed as raw
     *       bytes rather than served as HTTP;
     *   <li>a PROXY header sent without one received ({@link #withSendProxyProtocol}) names the
     *       server connection's remote address as its destination, not the address the client
     *       connected to, and none is sent when the client and that address are of different
     *       address families;
     *   <li>a server that rejects the server name the proxy sends with an {@code unrecognized_name}
     *       alert is tried again without SNI ({@link #withTlsRetryWithoutSni});
     *   <li>the TLS handshake with the server of an intercepted {@code CONNECT} runs before the
     *       {@code CONNECT} is answered ({@link MitmServerHandshake#EAGER}), so a failure answers it
     *       {@code 502}.
     * </ul>
     *
     * <p>{@link HttpFilters#proxyToClientResponse} may replace the proxy's own responses, as in
     * LittleProxy 2.x and by default ({@link GeneratedResponses#REPLACEABLE}); forks of LittleProxy
     * 1.x let it change them in place only, which {@code onHttp1(p ->
     * p.generatedResponses(GeneratedResponses.IN_PLACE))} restores.
     *
     * <p>Security fixes (strict request parsing, error pages that do not echo the request) are not
     * affected. Off by default.
     *
     * @param compatible whether HTTP/1's defaults are LittleProxy's
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withLittleProxyCompatibility(boolean compatible);

    /**
     * Same as {@code withLittleProxyCompatibility(true)}.
     *
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withLittleProxyCompatibility() {
        return withLittleProxyCompatibility(true);
    }

    /**
     * Sets the resolver used for upstream host names.
     *
     * @param serverResolver the resolver for upstream host names
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withServerResolver(HostResolver serverResolver);

    /**
     * Sets which destinations the proxy may connect to. <strong>The default denies internal
     * destinations</strong>: loopback, link-local (instance metadata), private, shared, reserved,
     * documentation and multicast addresses, IPv6 forms of them, and host names reserved for local
     * use ({@link DestinationPolicy#denyInternal()} lists them). A denied request is answered
     * {@code 403} (or the protocol's equivalent: a refused {@code CONNECT}, a SOCKS "connection not
     * allowed" reply), with the reason in the log and in the {@code destination.denied.*} stats.
     *
     * <p>The policy judges the address of every connection the proxy opens to a server, whatever
     * the client sent and however its host is spelled, on each new resolution; it does not apply to
     * the proxies of an {@link UpstreamProxyManager}, which are the operator's configuration, but to
     * the destination handed to one and to the address of a proxy any other {@link
     * ChainedProxyManager} returns. See {@link DestinationPolicy}.
     *
     * <p>This is the operator's setting only: nothing in a request can allow a destination. To
     * reach internal services, allow them: {@code DestinationPolicy.builder().allow("10.1.0.0/16")
     * .allowHost("api.internal").build()}, or turn the checks off with {@link
     * DestinationPolicy#permitAll()} for a proxy that is confined by other means.
     *
     * @param policy the policy; {@link DestinationPolicy#denyInternal()} by default
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withDestinationPolicy(DestinationPolicy policy);

    /**
     * Removes these headers (case-insensitively) from every request right before it is written
     * upstream: after all filters, so headers that filters added are removed too. It applies to
     * plain requests, requests inside intercepted (MITM) sessions, upgrade requests, and the
     * {@code CONNECT} requests sent to HTTP chained proxies; the bytes of an uninspected tunnel
     * are never touched. Trailers of these names are removed too. Replaces the names set so far; no names turns it off.
     *
     * @param names the request header names to strip before forwarding
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withStrippedRequestHeaders(String... names) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support stripping headers");
    }

    /**
     * Adds to the headers removed from requests sent upstream (see {@link #withStrippedRequestHeaders}).
     *
     * @param names the additional request header names to strip before forwarding
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap plusStrippedRequestHeaders(String... names) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support stripping headers");
    }

    /**
     * Removes distributed tracing headers ({@link org.microproxy.http.HttpHeaderNames#TRACING_HEADERS}:
     * {@code traceparent}, {@code tracestate}, {@code baggage}, the B3 headers, {@code uber-trace-id},
     * {@code X-Amzn-Trace-Id}, {@code X-Cloud-Trace-Context}, {@code grpc-trace-bin}, {@code
     * sentry-trace}) from requests sent upstream, so clients' trace
     * ids and baggage do not leak to servers. Adds to {@link #plusStrippedRequestHeaders}.
     *
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withoutTracingHeadersUpstream() {
        return plusStrippedRequestHeaders(org.microproxy.http.HttpHeaderNames.TRACING_HEADERS.toArray(String[]::new));
    }

    /**
     * Whether to remove HTTP/3 alternatives ({@code h3}, {@code h3-29}, {@code h3-Q050}, ...,
     * and Google QUIC's {@code quic}) from {@code Alt-Svc} response headers, keeping the other
     * alternatives (such as {@code h2=":443"}) and their parameters as they are. A header left
     * with no alternative is removed; {@code Alt-Svc: clear} is never touched.
     *
     * <p>A client that learns an origin speaks HTTP/3 may move to QUIC over UDP, which bypasses
     * the proxy: browsers never send QUIC through an HTTP proxy, and a transparent deployment
     * often redirects only TCP. Where the proxy is meant to see the traffic, that is a hole, so this
     * is on by default when {@link #withManInTheMiddle interception} or {@link #withTransparent
     * transparent mode} is configured, and off otherwise; except, with a {@linkplain
     * #withTransparentQuicPort transparent QUIC listener}, for clients whose traffic was redirected
     * to the proxy, whose QUIC reaches it too. Clients can still learn about HTTP/3 from DNS {@code
     * HTTPS} records, so transparent deployments without a QUIC listener should also block UDP
     * port 443, which makes clients fall back to TCP. Setting this applies to every client.
     *
     * <p>Responses from servers are rewritten before {@link HttpFilters#proxyToClientResponse}
     * sees them; short-circuit responses from filters (and the cache) after it.
     *
     * @param strip whether to remove HTTP/3 and QUIC advertisements from Alt-Svc headers
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withAltSvcH3Stripping(boolean strip) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support Alt-Svc rewriting");
    }

    /**
     * Same as {@code withAltSvcH3Stripping(true)}: clients are not told about HTTP/3 (see there).
     *
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withoutHttp3Advertisement() {
        return withAltSvcH3Stripping(true);
    }

    /**
     * Waits between attempts when a connection through one chained proxy (or the direct
     * fallback) fails and the next candidate from the {@link ChainedProxyManager} is tried, as
     * {@code backoff} says: {@link RetryBackoff#exponential} for exact doubling waits, {@link
     * RetryBackoff#exponentialWithJitter} for random ones ("full jitter"), {@link
     * RetryBackoff#fixed} for the same wait every time. It never waits before the first attempt or
     * after the last, stops waiting (and gives up on the request) when the client disconnects
     * meanwhile, and by default waits at most 30 seconds or the connect timeout in total per
     * request, whichever is less; once that is spent, the remaining candidates are tried without
     * waiting. The policy can set another budget ({@link RetryBackoff#withBudget}) or none ({@link
     * RetryBackoff#unbudgeted()}), to wait every time it names as LittleProxy forks that added a
     * backoff did.
     * The wait counts towards the connect phase of {@link FlowContext#timings()}. A request's
     * filters can choose another backoff ({@link HttpFilters#chainedProxyRetryBackoff()}). Off
     * ({@link RetryBackoff#none()}) by default, as in LittleProxy, which tries the next chained
     * proxy at once; {@code null} turns it off again.
     *
     * @param backoff the backoff between attempts, or {@code null} for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withChainedProxyRetryBackoff(RetryBackoff backoff) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support retry backoff");
    }

    /**
     * Exponential backoff with full jitter between chained proxy attempts: {@code
     * withChainedProxyRetryBackoff(RetryBackoff.exponentialWithJitter(initial, max))}. Before attempt
     * {@code n + 1} the proxy waits a random time between zero and {@code initial * 2^(n-1)},
     * capped at {@code max}. A {@code null} maximum is the initial wait; a {@code null} initial
     * wait turns the backoff off. For exact, unjittered waits use {@link
     * #withChainedProxyRetryBackoff(RetryBackoff)} with {@link RetryBackoff#exponential}.
     *
     * @param initial the ceiling of the delay before the first retry
     * @param max the ceiling of every retry delay
     * @return this bootstrap
     * @throws IllegalArgumentException if {@code initial} is not positive or {@code max} is below it
     */
    default HttpProxyServerBootstrap withChainedProxyRetryBackoff(Duration initial, Duration max) {
        return withChainedProxyRetryBackoff(initial == null ? RetryBackoff.none()
                : RetryBackoff.exponentialWithJitter(initial, max == null ? initial : max));
    }

    /**
     * Serves HTTP/2 to clients on intercepted TLS ({@link #withManInTheMiddle}) and the proxy
     * TLS listener ({@link #withSslContextSource}): the client
     * handshake offers {@code h2} and {@code http/1.1} through ALPN, and a client that picks
     * {@code h2} has each of its streams handled as an exchange of its own, concurrently, with the
     * same filters, cache, authentication, failure answers and trackers as HTTP/1 requests.
     * Requests reach servers as HTTP/1.1, each stream on a server connection of its own, unless
     * {@link #withHttp2Upstream} lets them share an HTTP/2 connection (as it does by default).
     * Limits are set with {@link #withHttp2Options}.
     *
     * <p>On by default when the optional {@code http2-codec} module is on the class path; {@code
     * false} offers clients HTTP/1.1 only. Without the module, a server left at the default speaks
     * HTTP/1.1 to clients (and logs so once), while starting one with {@code true} fails with
     * {@link IllegalStateException}.
     *
     * @param enabled whether the feature is enabled
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHttp2(boolean enabled) {
        if (!enabled) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support HTTP/2");
    }

    /**
     * Speaks HTTP/2 to origin servers that offer it: TLS connections to servers (intercepted
     * HTTPS, and the {@code https://} requests of {@link #withTlsOrigination}, secure WebSockets
     * included) offer {@code h2} and {@code http/1.1} through ALPN, and a server that picks {@code h2}
     * gets every exchange for it as a stream on one connection, shared by concurrent exchanges up
     * to the server's stream limit; others keep HTTP/1.1. Independent of {@link #withHttp2}, which
     * is about clients.
     *
     * <p>On by default when the optional {@code http2-codec} module is on the class path; {@code
     * false} offers servers HTTP/1.1 only. Without the module, a server left at the default speaks
     * HTTP/1.1 to servers (and logs so once), while starting one with {@code true} fails with
     * {@link IllegalStateException}.
     *
     * @param enabled whether the feature is enabled
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHttp2Upstream(boolean enabled) {
        if (!enabled) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support HTTP/2");
    }

    /**
     * Serves HTTP/2 with prior knowledge ({@code h2c}, RFC 9113 section 3.3) on the plain listener:
     * a connection that starts with the HTTP/2 connection preface is served as HTTP/2, its streams
     * being proxy requests like HTTP/1 ones ({@code :scheme} and {@code :authority} name the
     * target). Other connections stay HTTP/1.x; {@code Upgrade: h2c} is not supported. Off by
     * default; limits are set with {@link #withHttp2Options}.
     *
     * <p>Needs the optional {@code http2-codec} module on the class path: starting a server with
     * it enabled without the module fails with {@link IllegalStateException}.
     *
     * @param enabled whether the feature is enabled
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHttp2Cleartext(boolean enabled) {
        if (!enabled) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support HTTP/2");
    }

    /**
     * Serves only HTTP/2 with prior knowledge on the plain listener: as {@link #withHttp2Cleartext}
     * (which this implies), except that a connection that does not start with the HTTP/2
     * connection preface is not served as HTTP/1.x but treated as a connection error of type
     * {@code PROTOCOL_ERROR} (RFC 9113 section 3.4): it is sent {@code GOAWAY} and closed. For a
     * listener only HTTP/2 clients use, such as a reverse proxy in front of gRPC servers. Off by
     * default.
     *
     * <p>A server with it fails to start with a TLS listener ({@link #withSslContextSource}), SOCKS
     * ({@link #withSocksServer}, {@link #withSocksDetection}), transparent mode or a {@code tcp://}
     * reverse proxy, which all need connections that are not HTTP/2; and, like {@link
     * #withHttp2Cleartext}, without the optional {@code http2-codec} module.
     *
     * @param enabled whether the feature is enabled
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHttp2CleartextOnly(boolean enabled) {
        if (!enabled) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support HTTP/2");
    }

    /** {@return the HTTP/2 limits configured so far (never null)} */
    default Http2Options getHttp2Options() {
        return Http2Options.DEFAULT;
    }

    /**
     * Limits for HTTP/2 connections (see {@link Http2Options}); null restores the defaults.
     *
     * @param options the HTTP/2 connection limits
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHttp2Options(Http2Options options) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support HTTP/2");
    }

    /**
     * Serves HTTP/3 (RFC 9114, over QUIC): a UDP listener on the TCP listener's port number takes
     * QUIC connections with ALPN {@code h3}, and each request stream is an exchange of its own,
     * concurrently, with the same filters, cache, authentication, failure answers, logging and
     * trackers as HTTP/1 and HTTP/2 requests. Off by default; limits are set with {@link
     * #withHttp3Options}.
     *
     * <p>A reverse proxy ({@link #withReverseProxy}) serves its upstream this way: requests reach it
     * as HTTP/1.1, HTTP/2 ({@link #withHttp2Upstream}) or HTTP/3 ({@link #withHttp3Upstream}), as it
     * speaks, and responses sent over TCP advertise the listener with {@code Alt-Svc:
     * h3=":<port>"} (see {@link Http3Options.Builder#altSvc}).
     *
     * <p>A forward proxy serves HTTP/3 next to its own TLS listener ({@link #withSslContextSource}),
     * to clients that know it does, such as MASQUE clients: requests name their targets with
     * {@code :scheme} and {@code :authority}, {@code CONNECT} (RFC 9114 section 4.4) opens a tunnel
     * as an HTTP/1 or HTTP/2 one does, and CONNECT-UDP (RFC 9298) proxies UDP in HTTP Datagrams
     * (see {@link Http3Options.Builder#connectUdpTemplate}), here and, as {@link #withConnectUdp}
     * describes, on the TCP listener. Every HTTP/3 connection to clients takes WebSockets over
     * extended {@code CONNECT} (RFC 9220).
     *
     * <p>The listener presents the certificate of the proxy's TLS listener, which must provide it
     * as {@link KeyMaterial} ({@link SslContextSource#getKeyMaterial}), or, for a reverse proxy
     * without a TLS listener, one that a {@link org.microproxy.tls.CertificateAuthorityMitmManager}
     * issues for the name the client asks for. A forward proxy without a TLS listener, a
     * transparent proxy (its clients' QUIC goes to {@link #withTransparentQuicPort}) and a {@code
     * reverse:tcp://} proxy fail to start with HTTP/3 enabled.
     *
     * <p>Needs the optional {@code quic} and {@code http3-codec} modules on the class path:
     * starting a server with HTTP/3 enabled without them fails with {@link IllegalStateException}.
     *
     * @param enabled whether the feature is enabled
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHttp3(boolean enabled) {
        if (!enabled) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support HTTP/3");
    }

    /**
     * Speaks HTTP/3 to origin servers known to support it, whatever the client spoke: one QUIC
     * connection per server, shared by concurrent exchanges as streams. A server is known to
     * support HTTP/3 once one of its responses over TLS advertised {@code h3} on the same host in
     * {@code Alt-Svc} (remembered for its {@code ma}, and learned before the advertisement is
     * removed for clients), or when its host matches {@link #withHttp3UpstreamHosts}. A QUIC
     * handshake that fails or takes longer than {@link Http3Options#upstreamHandshakeTimeout()}
     * sends the request over TCP instead, and keeps the server on TCP for {@link
     * Http3Options#upstreamFailureTimeout()}. Only direct connections use HTTP/3: not those
     * through chained proxies or tunnels, nor those with a PROXY protocol header. Off by default.
     *
     * <p>Servers are validated with the MITM manager's trust ({@link
     * MitmManager#serverTrustManager}), or the JDK's default trust store without one.
     *
     * <p>Needs the optional {@code quic} and {@code http3-codec} modules on the class path:
     * starting a server with it enabled without them fails with {@link IllegalStateException}.
     *
     * @param enabled whether the feature is enabled
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHttp3Upstream(boolean enabled) {
        if (!enabled) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support HTTP/3");
    }

    /**
     * Servers reached over HTTP/3 without waiting for an {@code Alt-Svc} advertisement, on the
     * port of their {@code https} URI: those whose {@code host:port} one of these regular
     * expressions is found in, case-insensitively, as for {@link #withIgnoreHosts}. Takes effect with {@link #withHttp3Upstream}; replaces any
     * previous patterns, and none (the default) relies on {@code Alt-Svc} alone.
     *
     * @param patterns regular expressions for {@code host:port} names
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHttp3UpstreamHosts(String... patterns) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support HTTP/3");
    }

    /** {@return the HTTP/3 limits configured so far (never null)} */
    default Http3Options getHttp3Options() {
        return Http3Options.DEFAULT;
    }

    /**
     * Limits and timers for HTTP/3 (see {@link Http3Options}); null restores the defaults.
     *
     * @param options the HTTP/3 options
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHttp3Options(Http3Options options) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support HTTP/3");
    }

    /**
     * Serves CONNECT-UDP (MASQUE, RFC 9298) on a forward proxy's TCP listener, with or without
     * HTTP/3: an extended {@code CONNECT} with {@code :protocol connect-udp} on an HTTP/2 connection
     * (h2 on the TLS listener with {@link #withHttp2}, or {@link #withHttp2Cleartext h2c}), and the
     * HTTP/1.1 form, a {@code GET} with {@code Upgrade: connect-udp}. UDP payloads travel both ways
     * in DATAGRAM capsules on the stream (RFC 9297 section 3.5). A forward proxy with {@link
     * #withHttp3} serves CONNECT-UDP on its HTTP/3 listener and on its TCP listener whether or not
     * this is set. The template, bounds and QUIC inspection are {@link Http3Options}'s ({@link
     * Http3Options.Builder#connectUdpTemplate} and the rest). Off by default.
     *
     * <p>A reverse proxy fails to start with it. Needs the optional {@code quic} and {@code
     * http3-codec} modules on the class path: starting a server with it enabled without them fails
     * with {@link IllegalStateException}.
     *
     * @param enabled whether the feature is enabled
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withConnectUdp(boolean enabled) {
        if (!enabled) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support CONNECT-UDP");
    }

    /**
     * Shows every HTTP/2 frame the proxy receives or sends, on the client side and on connections
     * to servers, to {@code interceptor}, which may edit, drop and add frames within the rules
     * {@link FrameInterceptor} describes. One per proxy: a later call replaces it, and null removes
     * it. Without one (the default), frames cost nothing extra. It takes effect where HTTP/2 is
     * enabled ({@link #withHttp2}, {@link #withHttp2Upstream}, {@link #withHttp2Cleartext}), and
     * sees HTTP/3 frames where HTTP/3 is ({@link #withHttp3}, {@link #withHttp3Upstream}); other
     * HTTP/3 traffic reaches an interceptor through an {@link
     * org.microproxy.frames.Http3FramePipeline}.
     *
     * @param interceptor the interceptor, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withFrameInterceptor(FrameInterceptor interceptor) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support frame interception");
    }

    /** {@return the frame interceptor configured so far, or null} */
    default FrameInterceptor getFrameInterceptor() {
        return null;
    }

    /**
     * Shows every call into a script's hooks to {@code observer} (see {@link ScriptCallObserver}):
     * the scripting module ({@code --script}) passes it on to the script it loads. One per proxy: a
     * later call replaces it, and null removes it.
     *
     * @param observer the observer, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withScriptCallObserver(ScriptCallObserver observer) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support script call observers");
    }

    /**
     * Passes on what a hook was to judge when the hook fails, as Envoy's {@code failure_mode_allow}
     * does for its external services. Off by default: a hook that may change or drop what it is given
     * is a judgement, and one that throws, runs out of its time or budget, or returns what it may not,
     * means no. Then nothing is passed on, and what carried it ends: a WebSocket with close code 1011,
     * a raw TCP tunnel, a CONNECT-UDP flow, a QUIC stream (for a datagram, its connection), an HTTP/2 or
     * HTTP/3 stream, and a {@code CONNECT} whose filters failed to say whether to intercept it.
     *
     * <p>A client can make most hooks fail, by bytes that are no text or a message that takes long to
     * search. So turn this on only for hooks that merely record or improve traffic. A WebSocket frame
     * over {@link #withMaxWebSocketFrameBufferSize} then reaches the frame hook without its payload too,
     * rather than ending the connection (1009). Nothing passes while the JVM itself fails, by running out
     * of memory say. It changes nothing for filters' request and response
     * hooks, which always end the exchange when they fail, nor for WebSocket framing that RFC 6455
     * forbids.
     *
     * @param allow whether traffic passes unjudged when its hook fails
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHookFailureModeAllow(boolean allow) {
        if (!allow) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support a hook failure mode");
    }

    /** {@return the script call observer configured so far, or null} */
    default ScriptCallObserver getScriptCallObserver() {
        return null;
    }

    /**
     * Shows the bytes of every raw TCP tunnel to {@code interceptor}, which may rewrite, drop and
     * add them (mitmproxy's {@code tcp_message} and related hooks; see {@link TcpInterceptor} for
     * which tunnels). One per proxy: a later call replaces it, and null removes it. Without one
     * (the default), tunnels copy bytes through pooled buffers and cost nothing extra.
     *
     * <p>With an interceptor, TLS that does not carry HTTP is intercepted too, so the hooks see it
     * decrypted: a client whose ALPN offers only other protocols ({@code imap}, {@code mqtt}, ...)
     * is intercepted, the server being offered the same protocols and the client getting the
     * server's choice, rather than tunnelled (unless the other rules decline it; {@code
     * acme-tls/1} never is). Whatever the interceptor, an intercepted session is relayed as raw
     * TCP rather than served as HTTP when its ALPN protocol is not HTTP's, when its host is a
     * {@linkplain #withTcpHosts TCP host}, or, without ALPN, when its decrypted bytes do not start
     * like an HTTP request or its server speaks first (an SMTP banner).
     *
     * @param interceptor the interceptor, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withTcpInterceptor(TcpInterceptor interceptor) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support TCP interception");
    }

    /** {@return the TCP interceptor configured so far, or null} */
    default TcpInterceptor getTcpInterceptor() {
        return null;
    }

    /**
     * Shows the datagrams of every UDP flow the proxy relays (CONNECT-UDP, MASQUE, on a forward
     * proxy's HTTP/3 listener) to {@code interceptor}, which may rewrite, drop and add them; see
     * {@link UdpInterceptor}. One per proxy: a later call replaces it, and null removes it.
     *
     * @param interceptor the interceptor, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withUdpInterceptor(UdpInterceptor interceptor) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support UDP interception");
    }

    /** {@return the UDP interceptor configured so far, or null} */
    default UdpInterceptor getUdpInterceptor() {
        return null;
    }

    /**
     * Hosts whose connections are relayed as raw TCP even when they look like HTTP (mitmproxy's
     * {@code tcp_hosts}): plain bytes after a {@code CONNECT} are not served as HTTP, and an
     * intercepted TLS session is relayed decrypted rather than served as HTTP, its bytes going
     * through the {@link #withTcpInterceptor TCP hooks}. TLS is still intercepted, as for other
     * hosts; use {@link #withIgnoreHosts} to leave it untouched. Each pattern is a regular
     * expression searched for, ignoring case, in the target's host name and in the client's SNI
     * (without the port, as mitmproxy matches them). Replaces earlier patterns; none by default.
     *
     * @param patterns the regular expressions
     * @return this bootstrap
     * @throws IllegalArgumentException if a pattern is not a valid regular expression
     */
    default HttpProxyServerBootstrap withTcpHosts(String... patterns) {
        if (patterns.length == 0) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support TCP hosts");
    }

    /**
     * Shows the streams and datagrams of QUIC connections that the proxy intercepts without
     * speaking their protocol to {@code interceptor}, which may rewrite, drop and add their bytes;
     * see {@link QuicInterceptor}. One per proxy: a later call replaces it, and null removes it.
     *
     * <p>With an interceptor, transparent QUIC (and QUIC inside CONNECT-UDP flows, with {@link
     * Http3Options.Builder#connectUdpInterceptQuic}) whose ClientHello offers no HTTP/3 is
     * intercepted, rather than relayed untouched, unless the host rules, {@link
     * MitmManager#shouldIntercept} or the filters decline it: the proxy terminates the client's
     * QUIC with a certificate its CA issues, connects to the server with the client's ALPN
     * protocols, and relays each stream through the hooks. HTTP/3 is still served as HTTP/3, except
     * for the {@linkplain #withQuicHosts QUIC hosts}.
     *
     * @param interceptor the interceptor, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withQuicInterceptor(QuicInterceptor interceptor) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support QUIC interception");
    }

    /** {@return the QUIC interceptor configured so far, or null} */
    default QuicInterceptor getQuicInterceptor() {
        return null;
    }

    /**
     * Which intercepted QUIC connections' streams a {@link QuicInterceptor} that overrides {@link
     * QuicInterceptor#streamMessage} sees as whole messages, cut by a {@link
     * org.microproxy.quic.MessageFramer} chosen by ALPN or host; how large a message may be; and the
     * error code a stream is reset with when one is too large. {@link QuicFraming#defaults()} (DNS
     * over QUIC with its two-byte length prefix) by default.
     *
     * @param framing the framing
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withQuicFraming(QuicFraming framing) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support QUIC framing");
    }

    /** {@return the QUIC framing configured so far} */
    default QuicFraming getQuicFraming() {
        return QuicFraming.defaults();
    }

    /**
     * Hosts whose intercepted QUIC is relayed stream by stream, as raw QUIC, whatever its ALPN: the
     * QUIC counterpart of {@link #withTcpHosts}. Their HTTP/3 is not served as HTTP/3 (filters
     * and frame hooks do not see it); its streams go through the {@link #withQuicInterceptor QUIC
     * hooks}, as other protocols' do, and QUIC that offers no HTTP/3 is intercepted even without
     * an interceptor. The other rules still decide whether to intercept at all; use {@link
     * #withIgnoreHosts} to relay a host untouched. Each pattern is a regular expression searched
     * for, ignoring case, in the server's host name and in the client's SNI (without the port).
     * Replaces earlier patterns; none by default.
     *
     * @param patterns the regular expressions
     * @return this bootstrap
     * @throws IllegalArgumentException if a pattern is not a valid regular expression
     */
    default HttpProxyServerBootstrap withQuicHosts(String... patterns) {
        if (patterns.length == 0) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support QUIC hosts");
    }

    /**
     * Adds an observer alongside the configured activity trackers.
     *
     * @param activityTracker the observer to add
     * @return this bootstrap
     */
    HttpProxyServerBootstrap plusActivityTracker(ActivityTracker activityTracker);

    /**
     * Global bandwidth limits for server traffic; 0 means unlimited.
     *
     * @param readThrottleBytesPerSecond the inbound bandwidth limit in bytes per second, or zero for unlimited
     * @param writeThrottleBytesPerSecond the outbound bandwidth limit in bytes per second, or zero for unlimited
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withThrottling(
            long readThrottleBytesPerSecond, long writeThrottleBytesPerSecond);

    /**
     * Local address to bind for outbound connections.
     *
     * @param inetSocketAddress the local address to bind for outbound connections
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withNetworkInterface(InetSocketAddress inetSocketAddress);

    /**
     * Sets the maximum HTTP request or status line length in bytes.
     *
     * @param maxInitialLineLength the maximum request or status line length in bytes
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withMaxInitialLineLength(int maxInitialLineLength);

    /**
     * Sets the maximum HTTP header section size in bytes: of HTTP/1 request heads (where it wins
     * over {@link #withMaxRequestHeadersKb}) and of every server's response head. With {@link
     * #withMaxInitialLineLength}, it also sizes HTTP/2 and HTTP/3 clients' header lists, unless
     * {@link Http2Options#maxHeaderListSize()} or {@link Http3Options#maxFieldSectionSize()} is
     * set, or that protocol has a {@link #withMaxRequestHeadersKb max_request_headers_kb} (its
     * own policy's or this bootstrap's), which then sizes them instead, whatever this is.
     *
     * @param maxHeaderSize the maximum header section size in bytes
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withMaxHeaderSize(int maxHeaderSize);

    /**
     * Largest body piece handed to filters when streaming.
     *
     * @param maxChunkSize the maximum streamed body chunk size in bytes
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withMaxChunkSize(int maxChunkSize);

    /**
     * Accept origin-form requests ({@code GET /path}) as if the proxy were the origin.
     *
     * @param allowRequestToOriginServer whether to accept origin-form requests
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withAllowRequestToOriginServer(boolean allowRequestToOriginServer);

    /**
     * Whether a forward proxy fetches an {@code https://} URI a client asks for directly, rather
     * than through {@code CONNECT}, by opening TLS to the server itself: an absolute-form {@code
     * GET https://example.com/} sent in plain HTTP, an HTTP/2 stream with {@code :scheme https} on
     * an {@code h2c} connection or the proxy's TLS listener, or a secure WebSocket (an absolute
     * {@code wss://} URI, or extended {@code CONNECT} with {@code :scheme https}). The server's
     * certificate is checked as an intercepted server's is (the {@link MitmManager}'s server TLS
     * context, or the JVM's default trust without one), and the connection is pooled, and speaks
     * HTTP/2 ({@link #withHttp2Upstream}) or HTTP/3 ({@link #withHttp3Upstream}), as an
     * intercepted server's would. On by default.
     *
     * <p>Turned off, such requests are refused with {@link ProxyFailure.BadRequest} ({@code 400}),
     * so that plain-HTTP clients reach TLS servers only through tunnels, which host rules and
     * {@link HttpFilters#proxyToServerAllowMitm} see as such. An {@code https://} URI that a filter
     * or script gives a request is fetched over TLS either way, as are requests inside intercepted
     * sessions and a reverse proxy's {@code https://} upstream: they are the proxy's choice, not
     * the client's.
     *
     * @param enabled whether to originate TLS for clients' {@code https://} requests
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withTlsOrigination(boolean enabled) {
        if (enabled) return this;
        throw new UnsupportedOperationException(getClass().getName() + " cannot refuse https:// requests");
    }

    /**
     * Name used in the {@code Via} header (RFC 9110 section 7.6.3), the proxy's pseudonym: a request
     * whose {@code Via} already carries it has been through this proxy and is refused with {@code 508}
     * as a loop. Defaults to a name that is unique to this proxy instance ({@code microproxy-} and
     * eight random hex digits), so that two MicroProxy hops, one behind the other, never take each
     * other for a loop. Set one to get a stable name in logs; then give every hop of a chain its own.
     * It must be a token or a {@code host[:port]}: no spaces, commas or parentheses.
     *
     * @param alias the name used in Via headers
     * @return this bootstrap
     * @throws IllegalArgumentException if the name is empty or has a character that cannot be in one
     */
    HttpProxyServerBootstrap withProxyAlias(String alias);

    /**
     * Changes which header fields a {@code Connection} token cannot remove (RFC 9110 section
     * 7.6.1) from requests and responses the proxy forwards. Always protected are those the proxy
     * itself goes by, such as {@code Host}, {@code Authorization}, {@code Cookie}, {@code
     * Content-Length} and {@code Cache-Control}. Protected too are those that hops in front of a
     * proxy commonly write about its client, such as {@code Forwarded}, {@code X-Forwarded-*},
     * {@code X-Real-IP} and {@code traceparent}; the documentation has both lists (Security,
     * "Connection tokens and protected headers"). A token that names a protected field is ignored
     * and the field is forwarded; the default is not to refuse such a message, because the token
     * may be honest (RFC 9110 lets a proxy remove the field, it does not ask it to). Add the names
     * of other fields that a hop in front of the proxy sets. Those a filter or script sets need
     * none of this: tokens act as a message arrives, before anything is added to it.
     *
     * @param names field names, in any case; with a {@code *} at the end, all that start so; with a
     *     {@code -} before it, a name that hops commonly write and that clients may remove all the same
     * @return this bootstrap
     * @throws IllegalArgumentException if a name is none, or one with a {@code -} is always protected
     */
    default HttpProxyServerBootstrap plusProtectedHeaders(String... names) {
        throw new UnsupportedOperationException(getClass().getName() + " does not protect headers");
    }

    /**
     * Decompresses request bodies that clients sent with a {@code Content-Encoding}, so that filters, mirrors
     * and servers get them plain, with limits against decompression bombs ({@link RequestDecompression}). Off by
     * default.
     *
     * @param decompression the settings, or null to forward bodies as they come
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withRequestDecompression(RequestDecompression decompression) {
        if (decompression == null) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not decompress requests");
    }

    /**
     * How request bodies are decompressed.
     *
     * @return the settings {@link #withRequestDecompression} was given, or null when they are not
     */
    default RequestDecompression getRequestDecompression() {
        return null;
    }

    /**
     * Whether {@code TRACE} requests are forwarded. They are refused with {@code 405} by default: a
     * server that answers {@code TRACE} reflects the request, cookies and credentials included,
     * which is what cross-site tracing reads. With this on, {@code TRACE} is forwarded, and
     * answered by the proxy itself when its {@code Max-Forwards} is zero (RFC 9110 section 9.3.8);
     * what the proxy reflects leaves out {@code Authorization}, {@code Proxy-Authorization} and
     * {@code Cookie}. Off by default.
     *
     * @param allow whether to forward {@code TRACE} requests
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withAllowTrace(boolean allow) {
        if (!allow) return this;
        throw new UnsupportedOperationException(getClass().getName() + " cannot allow TRACE");
    }

    /**
     * Require a PROXY protocol (v1 or v2) header on every inbound connection: the same as {@link
     * #withAcceptProxyProtocol(ProxyProtocolMode)} with {@link ProxyProtocolMode#REQUIRED}, or
     * {@link ProxyProtocolMode#OFF} for {@code false}. It needs {@link
     * #withProxyProtocolTrustedSources}.
     *
     * <p>QUIC connections have no such header: starting fails with HTTP/3 ({@link #withHttp3}) or
     * transparent QUIC ({@link #withTransparentQuicPort}) too, unless {@link
     * Http3Options.Builder#quicWithoutProxyProtocol} allows their clients to go without.
     *
     * @param acceptProxyProtocol whether to accept PROXY protocol on client connections
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withAcceptProxyProtocol(boolean acceptProxyProtocol);

    /**
     * Whether client connections start with a PROXY protocol header (v1 or v2), read before
     * anything else on the connection (before TLS on a TLS listener, before SOCKS or HTTP/2
     * detection). The source it names is the client from then on: {@link
     * FlowContext#getClientAddress()}, {@link ClientDetails}, access logs ({@code
     * %DOWNSTREAM_REMOTE_ADDRESS%}) and the header sent on with {@link #withSendProxyProtocol}.
     * Once a connection's first byte has come, the rest of a header must arrive within 5 seconds
     * (or the idle timeout, if shorter), or the connection is closed.
     *
     * <p>Limits, logs, bindings of credentials and rules believe that address, so the server starts
     * only if {@link #withProxyProtocolTrustedSources} says from which peers a header counts.
     *
     * @param mode {@link ProxyProtocolMode#OFF} (the default), {@link ProxyProtocolMode#REQUIRED}
     *     or {@link ProxyProtocolMode#OPTIONAL}
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withAcceptProxyProtocol(ProxyProtocolMode mode) {
        return switch (java.util.Objects.requireNonNull(mode, "mode")) {
            case OFF -> withAcceptProxyProtocol(false);
            case REQUIRED -> withAcceptProxyProtocol(true);
            case OPTIONAL -> throw new UnsupportedOperationException(
                    getClass().getName() + " does not support optional PROXY protocol");
        };
    }

    /**
     * The peers whose PROXY protocol headers are honored, as IP addresses or CIDR ranges ({@code
     * 10.0.0.0/8}, {@code 192.0.2.10}, {@code fd00::/8}): the load balancers in front of the
     * proxy. A connection from another peer that starts with a PROXY header is closed, whichever
     * the mode; with {@link ProxyProtocolMode#REQUIRED} every connection from another peer is
     * closed, and with {@link ProxyProtocolMode#OPTIONAL} one without a header is served as it
     * came. With none (the default) a server that accepts PROXY headers does not start.
     *
     * <p>{@code any}, alone, honors headers from every peer: whoever can reach the listener can then
     * claim any address. Only for a listener that nothing but load balancers can reach. It logs a
     * warning.
     *
     * @param sources IP addresses or CIDR ranges, or {@code any} alone
     * @return this bootstrap
     * @throws IllegalArgumentException if an entry is not an IP literal or a CIDR range
     */
    default HttpProxyServerBootstrap withProxyProtocolTrustedSources(String... sources) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support PROXY protocol trusted sources");
    }

    /**
     * The hops in front of the proxy whose {@code X-Forwarded-For} and {@code Forwarded} headers are
     * believed, as IP addresses or CIDR ranges ({@code 10.0.0.0/8}, {@code 192.0.2.10}, {@code
     * fd00::/8}). A request that arrives from a trusted peer (the address that connected, or the one
     * a PROXY protocol header named) has its client address taken from the header: the right-most
     * address that is not itself trusted, never a value from an untrusted peer, and never one to the
     * left of it. That address is {@link FlowContext#getClientAddress()} for the request: what logs,
     * statistics, filters and scripts, rate and concurrency limiters, external authorization and the
     * source CIDRs of a {@link CredentialBinding} see; {@link FlowContext#getDirectClientAddress()}
     * stays the TCP peer. A request from any other peer is judged by its own address, whatever
     * headers it carries. None (the default) trusts no hop: the headers are never read.
     *
     * @param sources IP addresses or CIDR ranges; none to trust no hop
     * @return this bootstrap
     * @throws IllegalArgumentException if an entry is not an IP literal or a CIDR range
     */
    default HttpProxyServerBootstrap withTrustedProxies(String... sources) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support trusted proxies");
    }

    /**
     * The addresses that many clients share, such as a NAT gateway's or that of a load balancer without a
     * PROXY header, as IP addresses or CIDR ranges: {@link #withMaxConnectionsPerClient} does not count
     * their connections as one client's, only against the global limits. Nothing else changes for them:
     * unlike {@link #withTrustedProxies}, no header of theirs is believed.
     *
     * @param addresses IP addresses or CIDR ranges; none for no such address
     * @return this bootstrap
     * @throws IllegalArgumentException if an entry is not an IP literal or a CIDR range
     */
    default HttpProxyServerBootstrap withSharedClientAddresses(String... addresses) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support shared client addresses");
    }

    /**
     * The one header the {@linkplain #withTrustedProxies trusted hops} write to name the client:
     * {@code x-forwarded-for} (the default) or {@code forwarded} (RFC 7239). Only that header is read;
     * the other is ignored even when present, because a client can write it, and a hop that writes only
     * {@code Forwarded} would otherwise let a client's own {@code X-Forwarded-For} name it. A reverse proxy
     * and a relay write the same one to their servers ({@link #withForwardedHeaders}).
     *
     * @param header {@code x-forwarded-for} or {@code forwarded}
     * @return this bootstrap
     * @throws IllegalArgumentException for any other value
     */
    default HttpProxyServerBootstrap withTrustedProxyHeader(String header) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support trusted proxies");
    }

    /**
     * What a reverse proxy and a relay tell the servers of the client, in {@code X-Forwarded-For} and
     * {@code X-Forwarded-Proto}, or in {@code Forwarded} where that is the {@linkplain
     * #withTrustedProxyHeader trusted hops'} field. By default ({@link ForwardedHeadersAction#SET}) the proxy
     * says it, and what a client says of itself does not go on. Other proxies leave such fields alone.
     *
     * @param action what to do with such fields
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withForwardedHeaders(ForwardedHeadersAction action) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support forwarded headers");
    }

    /**
     * Also tells the servers the {@code Host} the client asked for, in {@code X-Forwarded-Host} (or as {@code
     * host=} in {@code Forwarded}). Off by default: the client chooses that name, and a server that builds links
     * from it, in mails say, sends others wherever a client likes. A name that a {@linkplain #withReverseRoutes
     * route} is for is always sent. A trusted hop's {@code X-Forwarded-Host} stays instead.
     *
     * @param send whether to send the client's {@code Host}, whatever it is
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withForwardedHost(boolean send) {
        if (!send) return this;
        throw new UnsupportedOperationException(getClass().getName() + " does not support forwarded headers");
    }

    /**
     * Send a PROXY protocol v1 header to the final server: first on a direct connection, or
     * through the tunnel once an HTTP chained proxy has accepted the CONNECT. It is not sent where
     * there is no tunnel to the final server: through SOCKS chained proxies, or with plain
     * requests forwarded to an HTTP chained proxy. Server connections that carry the header belong
     * to one client, so the shared server connection pool is not used while this is on.
     *
     * @param sendProxyProtocol whether to send PROXY protocol to upstream servers
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withSendProxyProtocol(boolean sendProxyProtocol);

    /**
     * Accept HTTP/1.1 requests that carry both {@code Transfer-Encoding} and {@code
     * Content-Length}, as RFC 9112 section 6.1 allows a server to: the {@code Content-Length} is
     * removed, the body is read by its chunked coding alone, and the client connection is closed
     * after the response, so that whatever follows the body is never read as another request.
     * Only a sound transfer coding qualifies: {@code chunked} exactly once, as the final coding,
     * with a {@code Content-Length} that is valid on its own, on a request that is neither a {@code
     * CONNECT} nor an {@code Upgrade}. Anything else, and every such request from an HTTP/1.0
     * client, is still answered {@code 400}. Accepted requests are flagged: {@link
     * FlowContext#isChunkedWithContentLength()}, {@code %MP_CHUNKED_LENGTH%} in access logs, and the
     * {@code downstream_rq_chunked_length} counter.
     *
     * <p>Off by default, with LittleProxy compatibility too (LittleProxy answers such requests
     * {@code 400}): a request with both framings is the classic request smuggling vector, and
     * rejecting it is the safe answer. Turn it on only for clients known to send such requests.
     * HTTP/1's own policy can decide too ({@link Http1PolicyBuilder#allowChunkedLength}), and
     * wins over this.
     *
     * @param allow whether to accept requests with both {@code Transfer-Encoding} and {@code
     *     Content-Length}
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withAllowChunkedLength(boolean allow) {
        if (!allow) return this;
        throw new UnsupportedOperationException(getClass().getName() + " cannot accept requests with both framings");
    }

    /**
     * Whether an HTTP/1.x client that ends its output (a TCP half-close, or a TLS {@code
     * close_notify}) while its request waits for the server's response still gets that response.
     *
     * <p>Off by default. A client that exits or gives up ends its connection in the same way, and
     * the proxy cannot tell the two apart. So once a request has waited for a second or two, for the
     * response or for more of it, the client's end also ends the request to the server, which would
     * otherwise go on for as long as the server takes, or until the idle timeout. An answer that comes sooner is sent. Turn this on
     * for clients that shut down their output after a request and then wait for a slow answer, or one with pauses, such
     * as {@code printf ... | nc}. A connection that the client resets still ends its request, unless
     * it uses TLS 1.2 or older: there the proxy could write no answer once it has read the client's
     * {@code close_notify}. So with this on it does not read such clients while their requests wait,
     * and notices no end of theirs before it writes to them.
     *
     * @param keep whether to keep such requests
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withHalfClosedClients(boolean keep) {
        if (!keep) return this;
        throw new UnsupportedOperationException(getClass().getName() + " cannot keep the requests of half-closed clients");
    }

    /**
     * Largest WebSocket frame payload buffered for {@link
     * HttpFilters#webSocketFrameReceived(org.microproxy.http.WebSocketFrame, boolean)}; larger
     * frames are streamed and reported as truncated. Default 1 MiB.
     *
     * @param maxBytes the maximum buffered WebSocket frame size in bytes
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withMaxWebSocketFrameBufferSize(int maxBytes);

    /**
     * Largest WebSocket message, in bytes, that the proxy joins from its frames for {@link
     * HttpFilters#filterWebSocketMessage(org.microproxy.http.WebSocketMessage, boolean)} or inflates
     * (permessage-deflate) for the frame and message hooks. A larger message, or one that inflates
     * past it (a decompression bomb), fails the connection with close code 1009. Default 16 MiB.
     *
     * @param maxBytes the maximum message size in bytes
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withMaxWebSocketMessageSize(int maxBytes);

    /**
     * Shares server connections between all clients instead of keeping them per client
     * connection. A connection is leased for one exchange and returned to the pool when the
     * response completes with keep-alive. Disabled by default.
     *
     * @param useSharedServerConnectionPool whether to share reusable upstream connections
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withSharedServerConnectionPool(boolean useSharedServerConnectionPool);

    /**
     * Selects the shared upstream connection pool implementation.
     *
     * @param poolType the shared connection pool implementation
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withServerConnectionPoolType(ServerConnectionPoolType poolType);

    /**
     * The most client connections the proxy holds open at once, Envoy's {@code
     * global_downstream_max_connections}, on all its listeners together, the transparent QUIC
     * listener's flows included. Over the limit, a new connection is accepted and closed at once,
     * before anything is read from it, and counted in {@code
     * listener.<address>.downstream_cx_overflow}. A tunnel in a stream of HTTP/2 or HTTP/3 counts as
     * a connection, and is answered {@code 503} without a place.
     *
     * <p>Unset, the limit is worked out from the JVM's maximum heap and the process's file
     * descriptors, at most 50,000 (Envoy has no default), and the memory of the connections is
     * limited to half the heap. A limit set here stands, and makes room for as many HTTP/1
     * connections. Zero means no limit, neither on their number nor on their memory, and is warned
     * about at the start. A relay's ports for agents have places of their own: a quarter of a limit
     * worked out, or as many as a limit set here.
     *
     * <p>A server and its clones ({@link HttpProxyServer#clone()}) count their connections against
     * one limit, as Envoy's counts all the listeners of its process: a bootstrap from {@code
     * clone()} keeps the server's limits and counts, until this method or {@link
     * #withMaxConnectionsPerClient} gives it limits of its own. Servers started from separate
     * bootstraps count separately.
     *
     * @param maxConnections the most client connections at once, or 0 for no limit
     * @return this bootstrap
     * @throws IllegalArgumentException if {@code maxConnections} is negative
     */
    HttpProxyServerBootstrap withGlobalDownstreamMaxConnections(int maxConnections);

    /**
     * The most bytes of bodies the proxy holds whole at once, all together: those that filters, scripts and
     * body rules asked to see whole, what they come to decompressed, bodies kept for retries and the
     * cache, and WebSocket messages joined for filters. Each has a limit of its own besides. A body counts
     * for as often as it is copied: twice as it came, three times decompressed. One client address may have
     * a quarter of it, and without a login no more than a third of what is free; one server that clients
     * choose a quarter, or half while others leave it free. Copies for a request mirror count too.
     * The first 16 KB of each client connection always fit, besides.
     *
     * <p>A request that finds no room is answered {@code 413}, a response {@code 502}, both with {@code
     * held_bodies_full} in the response code details; one buffered only for the cache or for compression
     * is streamed instead, one kept for retries is not retried, and a mirror gets no copy.
     *
     * @param bytes the most bytes, or 0 for no limit; a quarter of the JVM's maximum heap by default
     * @return this bootstrap
     * @throws IllegalArgumentException if {@code bytes} is negative
     */
    default HttpProxyServerBootstrap withMaxHeldBodyBytes(long bytes) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support a limit on held bodies");
    }

    /**
     * The most connections one client address may hold open at once, counted as for {@link
     * #withGlobalDownstreamMaxConnections}. Over the limit, the client's new connection is accepted
     * and closed at once, and counted in {@code listener.<address>.downstream_cx_overflow_per_client}.
     * A client is an IPv4 address or the {@code /64} of an IPv6 address: the TCP or UDP peer's, or
     * the PROXY header's source once it is read. Envoy has no such limit.
     *
     * <p>Unset, it is a quarter of the global limit, and leaves out peers that stand for many
     * clients: loopback ones and those {@link #withTrustedProxies} names. Until a login succeeds on
     * one of its connections, a client may also hold no more than a third of what is free. Set here, it
     * counts every peer. Neither counts {@link #withSharedClientAddresses}. Zero means no limit. A server and its clones share it as they share the global limit.
     *
     * @param maxConnections the most connections at once from one client address, or 0 for no limit
     * @return this bootstrap
     * @throws IllegalArgumentException if {@code maxConnections} is negative
     */
    HttpProxyServerBootstrap withMaxConnectionsPerClient(int maxConnections);

    /**
     * Pooled connections per target ({@code host:port}); default 10.
     *
     * @param maxConnectionsPerHost the maximum pooled connections per destination
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withMaxConnectionsPerHost(int maxConnectionsPerHost);

    /**
     * Pooled connections in total; default 200. When the limit is reached, requests wait up to the
     * connect timeout for a connection and then get {@code 503}.
     *
     * @param maxConnections the maximum pooled connections across destinations
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withMaxConnections(int maxConnections);

    /**
     * Sets Envoy's circuit breakers for the upstreams: how many connections, requests waiting for
     * a connection, requests in progress and retries the proxy may have with each destination
     * {@code host:port} (when it goes straight to the server) or each chained proxy (when it goes
     * through one) at once. Over a threshold the request, or the {@code CONNECT}, is answered
     * {@code 503} at once with the {@code UO} response flag, and {@code
     * cluster.<cluster>.upstream_cx_overflow} or {@code upstream_rq_pending_overflow} counts it.
     *
     * <p>The default is {@link CircuitBreakers#unlimited()}: no limits, as before the breakers
     * existed. {@link CircuitBreakers#defaults()} has Envoy's thresholds (1024 connections, 1024
     * pending requests, 1024 requests and 3 retries per upstream). Unlike the shared pool's limits ({@link
     * #withMaxConnectionsPerHost}), they apply whether or not the pool is on, and refuse rather than
     * wait.
     *
     * @param circuitBreakers the thresholds, by default and per upstream
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withCircuitBreakers(CircuitBreakers circuitBreakers) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support circuit breakers");
    }

    /**
     * The circuit breakers set so far ({@link #withCircuitBreakers}).
     *
     * @return the circuit breakers, {@link CircuitBreakers#unlimited()} unless set
     */
    default CircuitBreakers getCircuitBreakers() {
        return CircuitBreakers.unlimited();
    }

    /**
     * Sets Envoy's retry policy for requests to servers: which failures and responses send a
     * request again ({@code retry_on}), how many times, how long each attempt may wait for its
     * response head, and the backoff between attempts. Only requests that are safe to send again
     * are retried: idempotent methods (unless the policy opts in to the others), bodies the proxy
     * could read in full (up to {@link RetryPolicy#maxReplayBytes()}), and never once any of the
     * response has reached the client. A request whose retries run out gets the last attempt's
     * answer with the {@code URX} response flag.
     *
     * <p>The default is none (null): the proxy retries only what it always has (a stale kept-alive
     * connection, a stream an HTTP/2 or HTTP/3 server did not process, the next route of a {@link
     * ChainedProxyManager}).
     *
     * <p>A retry also needs room under the upstream's {@code max_retries} circuit breaker ({@link
     * #withCircuitBreakers}), or, for a policy with a {@link RetryPolicy#budget() retry budget},
     * which overrides {@code max_retries} as in Envoy, in that budget; one refused is not sent,
     * and the attempt's answer gets the {@code UO} response flag. A request's filters can choose
     * a policy of their own ({@link HttpFilters#retryPolicy()}).
     *
     * @param retryPolicy the policy, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withRetryPolicy(RetryPolicy retryPolicy) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support a retry policy");
    }

    /**
     * The retry policy set so far ({@link #withRetryPolicy}).
     *
     * @return the policy, or null for none
     */
    default RetryPolicy getRetryPolicy() {
        return null;
    }

    /**
     * Sets Envoy's outlier detection for the upstreams, by consecutive failures: a chained proxy,
     * or a destination {@code host:port} the proxy goes straight to, that fails {@link
     * OutlierDetection#consecutive5xx()} times in a row is ejected for a while. An ejected chained
     * proxy is passed over by the routes of the {@link ChainedProxyManager}; a request whose every
     * route is ejected, such as one straight to an ejected server, is answered {@code 503} at once
     * with the {@code UH} response flag. {@code cluster.<cluster>.outlier_detection.*} counts the
     * ejections.
     *
     * <p>The default is none (null): no upstream is ever ejected. {@link
     * OutlierDetection#defaults()} has Envoy's settings, under which at most 10% of a request's
     * routes may be ejected at once (none of a route of fewer than ten) unless {@link
     * OutlierDetection#maxEjectionPercent()} is raised.
     *
     * @param outlierDetection the settings, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withOutlierDetection(OutlierDetection outlierDetection) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support outlier detection");
    }

    /**
     * Checks chained proxies while the proxy runs: whether a tunnel through each reaches a target of the
     * operator's. One whose checks fail is tried after the healthy proxies of a request's route ({@link
     * ChainedProxyHealthCheck}). Those of an {@link UpstreamProxyManager} are checked by themselves; the
     * proxies that any other {@link ChainedProxyManager} or a script chooses are listed here. A check is
     * interrupted when its time is up: a {@link ChainedProxy} whose own methods wait and ignore that is
     * not checked again until they return.
     *
     * @param check the check, or null for none
     * @param proxies more proxies to check, each with the credentials its checks are to use
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withChainedProxyHealthCheck(ChainedProxyHealthCheck check,
            java.util.List<ChainedProxy> proxies) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support chained proxy health checks");
    }

    /**
     * The outlier detection set so far ({@link #withOutlierDetection}).
     *
     * @return the settings, or null for none
     */
    default OutlierDetection getOutlierDetection() {
        return null;
    }

    /**
     * Closes pooled connections idle for longer than this; {@code null} keeps them.
     *
     * @param idleTimeout the maximum idle time before a pooled connection is closed
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withPoolIdleTimeout(Duration idleTimeout);

    /**
     * How many requests one connection to a server or chained proxy may carry before the proxy
     * retires it: it takes no new request and closes once its requests in progress are done (the
     * cluster's {@code max_requests_per_connection} in Envoy). Zero, the default, for no limit.
     * Counts {@code upstream_cx_max_requests}.
     *
     * <p>An HTTP/1.1 connection is closed, rather than kept or pooled, when its last request's
     * response is complete. An HTTP/2 or HTTP/3 connection is retired as its last stream is
     * started: new exchanges go to a new connection, and it closes once its streams are done,
     * however long they take: {@link #withUpstreamDrainTimeout the drain timeout} does not apply,
     * as in Envoy, since the last stream is one the limit allowed. Every stream counts, a CONNECT
     * tunnel's to a chained proxy included.
     *
     * @param max the most requests per upstream connection; zero for no limit
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withUpstreamMaxRequestsPerConnection(int max) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support upstream connection limits");
    }

    /**
     * How long a connection to a server or chained proxy may live before the proxy retires it, as
     * {@link #withUpstreamMaxRequestsPerConnection} does (the cluster's {@code
     * max_connection_duration} in Envoy). Zero, the default, for no limit. Its age is counted from
     * when it can be used. Counts {@code upstream_cx_max_duration_reached}.
     *
     * <p>A connection is retired when it reaches the age, idle or not; an idle one closes then. An
     * HTTP/1.1 connection carries one request at a time: one in progress at that age ends first,
     * and the connection closes when it does. An HTTP/2 or HTTP/3 connection closes once its
     * streams are done, or at {@link #withUpstreamDrainTimeout the drain timeout}, which fails
     * those still in progress. A tunnel that is not intercepted is not cut: a {@code CONNECT}
     * tunnel's stream on an HTTP/2 connection to a chained proxy, or a WebSocket's stream, is left
     * open at the drain timeout, and the connection closes once the last of them ends.
     *
     * @param duration the longest an upstream connection may live; zero for no limit
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withUpstreamMaxConnectionDuration(Duration duration) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support upstream connection limits");
    }

    /**
     * How long a connection to a server or chained proxy retired for its age ({@link
     * #withUpstreamMaxConnectionDuration}) may keep its requests in progress before they are failed
     * and it is closed; default 5 seconds, as Envoy's {@code drain_timeout}. It applies to HTTP/2
     * and HTTP/3 connections, whose streams in progress may outlive the moment they were retired;
     * an HTTP/1.1 connection is retired only between requests. It does not apply to a connection
     * retired for its requests ({@link #withUpstreamMaxRequestsPerConnection}), whose last stream
     * the limit allowed, nor to streams that carry a tunnel or WebSocket, which are not cut.
     *
     * @param timeout the drain timeout; zero for none: a retired connection waits for its requests
     *     in progress however long they take
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withUpstreamDrainTimeout(Duration timeout) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support upstream connection limits");
    }

    /**
     * Lets intercepted (MITM) sessions take their server connection from the pool and return it
     * when the client disconnects, so other clients can reuse it. Requires the shared pool.
     * Connections are only shared by clients given the same {@link MitmManager#forConnection
     * manager}, and not at all when the manager sets up server connections per client (see {@link
     * MitmManager}).
     *
     * @param poolSharedMitmConnections whether intercepted sessions share upstream connections
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withPoolSharedMitmConnections(boolean poolSharedMitmConnections);

    /**
     * With {@link #withPoolSharedMitmConnections}, leases the server connection per intercepted
     * request rather than per session.
     *
     * @param poolPerRequestInMitm whether intercepted requests lease upstream connections individually
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withPoolPerRequestInMitm(boolean poolPerRequestInMitm);

    /**
     * Resolves server names with the validating DNSSEC resolver ({@link
     * org.microproxy.dns.DnssecHostResolver}) instead of the system resolver.
     *
     * @param useDnsSec whether to validate DNSSEC locally
     * @return this bootstrap
     */
    HttpProxyServerBootstrap withUseDnsSec(boolean useDnsSec);

    /**
     * How many questions a {@linkplain HttpProxyServer#reload reload} asks a new {@link ProxyAuthenticator} at a
     * time about the logins that the one before let in (default 64). What the login service can take decides: one
     * that answers in 100 ms confirms 64 / 0.1 s * 10 s = 6,400 logins within the default {@link
     * #withReloadLoginTimeout}. {@link org.microproxy.extras.BasicCredentials} are asked directly, without this limit.
     *
     * @param max the most at a time, 1 to 1000
     * @return this bootstrap
     * @throws IllegalArgumentException if it is out of that range
     */
    default HttpProxyServerBootstrap withReloadMaxLoginChecks(int max) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support reload settings");
    }

    /**
     * How long a {@linkplain HttpProxyServer#reload reload} waits for a new {@link ProxyAuthenticator} to confirm
     * the logins that the one before let in (default 10 seconds). What belongs to a login not confirmed by then
     * is ended; until then a user who was removed keeps what is open.
     *
     * @param timeout the longest wait in all, 1 millisecond to 1 hour
     * @return this bootstrap
     * @throws IllegalArgumentException if it is out of that range
     */
    default HttpProxyServerBootstrap withReloadLoginTimeout(Duration timeout) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support reload settings");
    }

    /**
     * How long exchanges in progress may take to finish when the proxy {@linkplain
     * HttpProxyServer#stop() stops}, and how long a drain lasts when the admin's {@code
     * /drain_listeners?graceful} starts one (default 10 seconds, Envoy's {@code --drain-time-s}).
     *
     * @param drainTime the drain time, not negative
     * @return this bootstrap
     * @throws IllegalArgumentException if it is negative
     */
    default HttpProxyServerBootstrap withDrainTime(Duration drainTime) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support a drain time");
    }

    /**
     * How a draining proxy tells clients to go elsewhere (default {@link DrainStrategy#GRADUAL},
     * as Envoy's {@code --drain-strategy}); see {@link HttpProxyServer#drain}.
     *
     * @param strategy the strategy
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withDrainStrategy(DrainStrategy strategy) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support drain strategies");
    }

    /**
     * Answers health checks on the proxy's own listener, as Envoy's health check filter does: a
     * request for {@code path} (its path without the query, exactly) gets {@code 200 OK} from the
     * proxy, or {@code 503} with {@code x-envoy-immediate-health-check-fail: true} while the health
     * check {@linkplain HttpProxyServer#setHealthCheckFailed fails} or the proxy is draining. With
     * {@code passThrough}, a healthy proxy forwards the request to its server instead (in reverse
     * mode, the upstream's own health); only the failures are answered by the proxy. Null turns
     * it off (the default).
     *
     * @param path the path, starting with {@code /}, or null for none
     * @param passThrough whether a healthy proxy forwards the request
     * @return this bootstrap
     * @throws IllegalArgumentException if the path does not start with {@code /}
     */
    default HttpProxyServerBootstrap withHealthCheckPath(String path, boolean passThrough) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support health checks");
    }

    /**
     * Serves Envoy's admin API on its own HTTP listener at {@code address}, apart from the proxy's
     * listeners: {@code /stats}, {@code /stats/prometheus}, {@code /ready}, {@code /server_info},
     * {@code /listeners}, {@code /clusters}, {@code /config_dump}, {@code /logging}, and, with
     * {@code POST}, {@code /healthcheck/fail}, {@code /healthcheck/ok}, {@code /drain_listeners}
     * and {@code /quitquitquit}; {@code /} lists them. Bind it to a loopback address (as {@code
     * --admin-port} does) unless {@link #withAdminToken a token} guards it: it can stop the proxy.
     * Starting the server fails closed: an address that is not loopback (a wildcard address, an
     * interface address, or a name that resolves to one) without a token throws {@link
     * IllegalStateException}, unless {@link #withAdminInsecure} allows it. The read-only {@linkplain
     * #withStatsListener stats listener} serves no mutating path and is exempt.
     * It turns {@linkplain #withMetrics metrics} on. Null (the default) means no admin listener.
     *
     * @param address the address to listen on (port 0 for any free port), or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withAdmin(InetSocketAddress address) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support an admin listener");
    }

    /**
     * Requires {@code token} on every admin request but {@code /ready}: as a bearer token
     * ({@code Authorization: Bearer <token>}), or as the password of basic authentication with any
     * user name (or as {@code user:password} itself, when the token has a colon). Null (the
     * default) requires nothing.
     *
     * @param token the token, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withAdminToken(String token) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support an admin listener");
    }

    /**
     * Lets the admin listener bind to an address that is not loopback with no {@linkplain
     * #withAdminToken token}, which starting the server refuses by default: anyone who can reach the
     * address can then stop or drain the proxy and change its log levels. Starting with this on
     * logs a warning that names the address. False (the default) refuses.
     *
     * @param insecure true to allow an unauthenticated admin listener on a non-loopback address
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withAdminInsecure(boolean insecure) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support an admin listener");
    }

    /**
     * Serves the stats and the health of the proxy, and nothing else, on an HTTP listener of their
     * own at {@code address}: {@code /stats}, {@code /stats/prometheus}, {@code /ready} and
     * {@code /live}, as the admin listener answers them ({@code GET} and {@code HEAD}); {@code /}
     * lists them. Nothing it answers changes the proxy, it needs no token and it never reads a
     * request's body, so it may listen on the pod's address for Prometheus and for probes while the
     * {@linkplain #withAdmin admin listener}, which can stop the proxy, stays on loopback. Whoever
     * can reach the address can read the stats, though, with the names of servers, backends and
     * users in them: an address that is not loopback logs a warning. It turns
     * {@linkplain #withMetrics metrics} on. Null (the default) means no stats listener.
     *
     * @param address the address to listen on (port 0 for any free port), or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withStatsListener(InetSocketAddress address) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support a stats listener");
    }

    /**
     * More paths for the {@linkplain #withStatsListener stats listener}'s answers, so that it fits
     * the layout the platform around it expects: {@code Map.of("/metrics", "/stats/prometheus",
     * "/health/liveness", "/live", "/health/readiness", "/ready")} answers Spring Boot Actuator's
     * paths too. The default is none.
     *
     * @param paths each extra path (starting with {@code /}) and the stats listener's path it answers as
     * @return this bootstrap
     * @throws IllegalArgumentException if an extra path does not start with {@code /} or is one of
     *     the listener's own, or a target is not one of {@code /stats}, {@code /stats/prometheus},
     *     {@code /ready} and {@code /live}
     */
    default HttpProxyServerBootstrap withStatsListenerPaths(java.util.Map<String, String> paths) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support a stats listener");
    }

    /**
     * A condition of the embedder's that {@code /ready} (on the admin and stats listeners) also
     * needs: while it is false, or throws, {@code /ready} answers {@code 503 NOT_READY}. It is
     * asked on every {@code /ready}, so it must be cheap. It does not change the proxy's state, its
     * {@linkplain #withHealthCheckPath health-check path} or {@code /live}. Null (the default) means none.
     *
     * @param check whether the embedder is ready, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withReadinessCheck(java.util.function.BooleanSupplier check) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support a readiness check");
    }

    /**
     * Envoy's overload manager ({@link OverloadManager}): resource monitors (the heap, the client
     * connections, the requests in progress) and the actions that shed load as their pressure
     * rises. Its pressures and actions are the admin's {@code /overload} and the gauges {@code
     * overload.*}; with {@link OverloadManager.Builder#failReadinessOnStopAcceptingRequests},
     * {@code /ready} answers {@code 503 OVERLOADED} while requests are refused. The server refuses
     * to start if a monitor cannot work: the connections monitor with a {@link
     * #withGlobalDownstreamMaxConnections} of 0, the heap monitor without a maximum heap. Null (the
     * default) means none. A clone runs its own, on the same configuration.
     *
     * @param manager the overload manager, or null for none
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withOverloadManager(OverloadManager manager) {
        throw new UnsupportedOperationException(getClass().getName() + " does not support an overload manager");
    }

    /**
     * {@return the overload manager set with {@link #withOverloadManager}, or null for none}
     */
    default OverloadManager getOverloadManager() {
        return null;
    }

    /**
     * The command line the proxy was started with, which the admin's {@code /server_info} shows
     * (secret values redacted) as Envoy shows its own; the launcher passes its arguments.
     *
     * @param options the arguments
     * @return this bootstrap
     */
    default HttpProxyServerBootstrap withCommandLineOptions(java.util.List<String> options) {
        return this;
    }

    /**
     * Starts the proxy with this configuration.
     *
     * @return the running proxy server
     */
    HttpProxyServer start();
}

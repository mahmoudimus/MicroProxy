package org.microproxy.impl;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.net.InetSocketAddress;
import java.security.cert.X509Certificate;
import java.util.concurrent.atomic.AtomicLongArray;
import java.util.EnumSet;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.Supplier;
import javax.net.ssl.SSLSession;
import org.microproxy.ClientDetails;
import org.microproxy.ClientHello;
import org.microproxy.DestinationPolicy;
import org.microproxy.FlowContext;
import org.microproxy.FlowTimings;
import org.microproxy.FlowTrace;
import org.microproxy.ProxyFailure;
import org.microproxy.ResponseFlag;
import org.microproxy.ResponseSource;
import org.microproxy.TunnelPrincipal;
import org.microproxy.http.HttpRequest;

/**
 * The context of one client connection, which also records the exchange in progress (exchanges on
 * an HTTP/1 connection run one at a time), or of one HTTP/2 stream, which records that stream's
 * exchange (streams run concurrently, so each has its own). {@link org.microproxy.FullFlowContext}s
 * made from it read the same record. Recording costs a few stores into fields allocated once per
 * connection (or stream).
 */
final class ClientFlowContext extends FlowContext implements RelayedUser {

    /** What was told that the request was let in, until it is told of the end; null for none. The serving thread's. */
    private DownstreamConnectionLimits.Permit letInBy;

    DownstreamConnectionLimits.Permit letInBy() {
        return letInBy;
    }

    void letInBy(DownstreamConnectionLimits.Permit permit) {
        letInBy = permit;
    }

    /** The exchange got no connection to a server as its client has as many as it may ({@link NoServerFiles}). */
    boolean noServerFiles;

    /** The place of the client's connection, which its uploads and its connections to servers count for; null for one without. */
    private DownstreamConnectionLimits.Permit place;

    DownstreamConnectionLimits.Permit place() {
        return place;
    }

    void place(DownstreamConnectionLimits.Permit place) {
        this.place = place;
    }

    DownstreamConnectionLimits.Permit tunnelPlace() {
        return tunnelPlace;
    }

    void tunnelPlace(DownstreamConnectionLimits.Permit place) {
        tunnelPlace = place;
    }

    // Marks for FlowTimings: System.nanoTime() values, 0 for "not yet".
    static final int DNS_START = 0;
    static final int DNS_END = 1;
    static final int CONNECT_START = 2;
    static final int CONNECT_END = 3;
    static final int TLS_START = 4;
    static final int TLS_END = 5;
    static final int REQUEST_SENT = 6;
    static final int FIRST_RESPONSE_BYTE = 7;
    static final int RESPONSE_COMPLETE = 8;
    private static final int EXCHANGE_MARKS = 9;

    // Atomic because full-duplex exchanges mark REQUEST_SENT from RequestPump while the exchange
    // thread marks FIRST_RESPONSE_BYTE and RESPONSE_COMPLETE.
    private final AtomicLongArray marks = new AtomicLongArray(EXCHANGE_MARKS);
    private long startNanos;
    private long startMillis;
    private long clientTlsStart;
    private long clientTlsEnd;
    /** Status of the server's final response for the current exchange; 0 for none. */
    private int upstreamStatus;
    /** The connection's context, for a stream's; null for the connection's own. */
    private final ClientFlowContext connectionFlow;
    /** The ClientHello that started the connection's session, once read. */
    private volatile ClientHello clientHello;
    /** A stream's bytes for the trackers (an HTTP/2 or HTTP/3 stream's flow, with trackers); else null. */
    private volatile TrackedBytes.Account trackedBytes;
    /** The stream carries a tunnel or session: its bytes are its own until the stream ends. */
    private volatile boolean tunnelBytes;
    /** The accounts of the exchange's streams to servers over HTTP/2, ended with its own. */
    private final java.util.List<TrackedBytes.Account> upstreamBytes = new java.util.concurrent.CopyOnWriteArrayList<>();
    /** The session's server (the client's proxy) the current exchange is forwarded through, or null. */
    private volatile String forwardedVia;
    /** The SOCKS version the client connection began with, or 0. */
    private volatile int socksVersion;
    /** Whether the client connection is a flow of the transparent QUIC listener. */
    private volatile boolean transparentQuic;
    /** Whether this HTTP/3 stream's request arrived as 0-RTT early data. */
    private volatile boolean earlyData;
    /** Whether the exchange's request had both Transfer-Encoding and Content-Length (withAllowChunkedLength). */
    private volatile boolean chunkedWithContentLength;
    /** The reverse-tunnel backend of the current exchange (a relay's or an agent's), or null. */
    private volatile String tunnelBackend;
    /** The place among the client connections of a stream that carries a tunnel, or null. */
    private volatile DownstreamConnectionLimits.Permit tunnelPlace;
    /** The backend a filter or script asked for the current exchange ({@link #requestTunnelBackend}), or null. */
    private volatile String requestedBackend;
    /** The agent of the current exchange's tunnel (a relay's or an agent's), or null. */
    private volatile String tunnelAgent;
    /** The current exchange's per-route filter configs ({@link #setFilterConfig}), or null for none. */
    private volatile java.util.Map<Class<?>, Object> filterConfigs;
    /** Set once the current exchange's filters are made: its filter configs are fixed. */
    private volatile boolean filterConfigsFixed;
    /**
     * Where the reverse route the current exchange's request matches as it arrived is looked for,
     * until it is (null then, and for no routes); and what was found.
     */
    private java.util.function.Supplier<RouteTable.Arrival> arrivingRoute;
    private RouteTable.Arrival arrivedOn = RouteTable.Arrival.NONE;
    /** The current exchange's own client details ({@link #exchangeUser}), or null for the connection's. */
    private volatile ClientDetails exchangeDetails;
    /** The current exchange is to be authenticated, and has not been yet ({@link #unauthenticated}). */
    private volatile boolean unauthenticated;
    /** A stream's flow whose details are its own for good ({@link #ownStream}): never the connection's. */
    private volatile boolean ownStream;

    // The outcome of the current exchange, for access logs; reset by startExchange. Tunnel
    // directions and a connection's reader thread write some of it, hence the atomic updates.
    private static final VarHandle FLAGS;
    private static final VarHandle BYTES_RECEIVED;
    private static final VarHandle BYTES_SENT;
    private static final VarHandle UPSTREAM_SENT;
    private static final VarHandle UPSTREAM_RECEIVED;
    private static final ResponseFlag[] FLAG_VALUES = ResponseFlag.values();

    static {
        try {
            MethodHandles.Lookup lookup = MethodHandles.lookup();
            FLAGS = lookup.findVarHandle(ClientFlowContext.class, "flags", long.class);
            BYTES_RECEIVED = lookup.findVarHandle(ClientFlowContext.class, "bytesReceived", long.class);
            BYTES_SENT = lookup.findVarHandle(ClientFlowContext.class, "bytesSent", long.class);
            UPSTREAM_SENT = lookup.findVarHandle(ClientFlowContext.class, "upstreamSent", long.class);
            UPSTREAM_RECEIVED = lookup.findVarHandle(ClientFlowContext.class, "upstreamReceived", long.class);
        } catch (ReflectiveOperationException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    /** The response flags, one bit per {@link ResponseFlag} ordinal. */
    @SuppressWarnings("unused") // through FLAGS
    private volatile long flags;
    @SuppressWarnings("unused") // through BYTES_RECEIVED
    private volatile long bytesReceived;
    @SuppressWarnings("unused") // through BYTES_SENT
    private volatile long bytesSent;
    @SuppressWarnings("unused") // through UPSTREAM_SENT
    private volatile long upstreamSent;
    @SuppressWarnings("unused") // through UPSTREAM_RECEIVED
    private volatile long upstreamReceived;
    private volatile ProxyFailure failure;
    private volatile String details;
    private volatile ResponseSource responseSource;
    /** Where the response the response hooks are handed came from, until one is sent. */
    private volatile ResponseSource hookSource;
    private volatile String transportFailure;
    private volatile InetSocketAddress upstreamAddress;
    private volatile InetSocketAddress upstreamLocalAddress;
    private volatile String upstreamCluster;
    private volatile String upstreamProtocol;
    private volatile String rewrittenPath;
    private volatile org.microproxy.VerifiedIdentity verifiedIdentity;
    private volatile SSLSession upstreamSslSession;
    /** The proxy's end of the client connection, or null. */
    private volatile InetSocketAddress localAddress;
    /** On a client connection's own context, the certificate its client presented to the listener, or null. */
    private volatile X509Certificate clientCertificate;
    /** The TCP peer, when a PROXY header named another client; else null. */
    private volatile InetSocketAddress directClientAddress;
    /** The destination of the PROXY header the connection started with, or null. */
    private volatile InetSocketAddress proxyProtocolDestination;
    /** The client address a trusted hop's {@code X-Forwarded-For} or {@code Forwarded} gave this exchange, or null. */
    private volatile InetSocketAddress derivedClientAddress;
    /** What the proxy tells the server of the exchange's client. */
    private volatile java.util.Map<String, org.microproxy.ForwardedField> forwardedFields = java.util.Map.of();
    /** The credential the exchange's client authenticated with (what {@code ProxyAuthenticator.credentials()} is keyed by), or null. */
    private volatile String principal;
    private volatile FlowTrace trace = FlowTrace.NONE;
    private volatile java.util.function.Function<HttpRequest, String> sharedCacheUrls;
    /** Tells where the exchange's requests go; null before its filters are made. */
    private volatile Reached reached;
    private volatile boolean otherUsers;
    private volatile boolean destinationDenied;
    private volatile boolean ownUpstream;
    private volatile boolean responseEndedByConnection;
    /** The extra destinations the current exchange may reach ({@link org.microproxy.HttpFilters#destinationAllowance}). */
    private volatile DestinationPolicy.Allowance destinationAllowance = DestinationPolicy.Allowance.NONE;

    ClientFlowContext(
            long connectionId,
            Supplier<InetSocketAddress> clientAddress,
            Supplier<SSLSession> clientSslSession,
            ClientDetails clientDetails) {
        super(connectionId, clientAddress, clientSslSession, clientDetails);
        this.connectionFlow = null;
    }

    /** The context of HTTP/2 stream {@code streamId} of {@code connection}'s client connection. */
    ClientFlowContext(ClientFlowContext connection, int streamId) {
        this(connection, streamId, org.microproxy.http.HttpVersion.HTTP_2_0);
    }

    /** The context of stream {@code streamId} of {@code connection}'s HTTP/2 or HTTP/3 client connection. */
    ClientFlowContext(ClientFlowContext connection, int streamId, org.microproxy.http.HttpVersion version) {
        super(connection, streamId, version);
        this.connectionFlow = connection;
        // The client handshake that the stream's connection began with.
        clientTlsStart = connection.clientTlsStart;
        clientTlsEnd = connection.clientTlsEnd;
        localAddress = connection.localAddress;
        directClientAddress = connection.directClientAddress;
        proxyProtocolDestination = connection.proxyProtocolDestination;
    }

    /**
     * The current exchange is to be authenticated on its own: until its authentication starts
     * ({@link #authenticated}), it is no one's, not the user's the connection (or the request before)
     * authenticated as. A request refused before authentication is logged and counted as no one's.
     */
    void unauthenticated() {
        ClientDetails own = new ClientDetails();
        own.setClientAddress(super.getClientDetails().getClientAddress());
        exchangeDetails = own;
        unauthenticated = true;
    }

    /**
     * A stream's flow that the stream authenticates on its own: no one's from the start, and never
     * the connection's details, whose user is the last one any of its streams was accepted as.
     */
    void ownStream() {
        unauthenticated();
        ownStream = true;
    }

    /** A stream's bytes for the trackers: null but for an HTTP/2 or HTTP/3 stream's flow, with trackers. */
    TrackedBytes.Account trackedBytes() {
        return trackedBytes;
    }

    void trackedBytes(TrackedBytes.Account account) {
        trackedBytes = account;
    }

    /** The stream's user is known ({@link TrackedBytes.Account#settle}); nothing without an account. */
    void settleBytes() {
        TrackedBytes.Account a = trackedBytes;
        if (a != null) a.settle();
    }

    /**
     * The stream's exchange has ended ({@link TrackedBytes.Account#end}), and with it its streams to
     * servers; nothing without an account. A stream that carries a tunnel or a session (an
     * intercepted {@code CONNECT}) keeps its own until it ends ({@link #finishBytes}).
     */
    void endBytes() {
        endUpstreamBytes();
        TrackedBytes.Account a = trackedBytes;
        if (a != null && !tunnelBytes) a.end();
    }

    /** The stream has ended: its bytes are all reported, a tunnel's or session's too. */
    void finishBytes() {
        endUpstreamBytes();
        TrackedBytes.Account a = trackedBytes;
        if (a != null) a.end();
    }

    /**
     * The stream carries a tunnel or a session from now on: {@link #endBytes} leaves its account
     * open. Its user is known by now, however the request got here (a relay's request a filter
     * sent off its backends' tunnels included): its bytes are reported as they come.
     */
    void tunnelBytes() {
        tunnelBytes = true;
        settleBytes();
    }

    /** {@code account} is the bytes of a stream of this exchange's to a server: it ends with the exchange's record. */
    void upstreamBytes(TrackedBytes.Account account) {
        upstreamBytes.add(account);
    }

    private void endUpstreamBytes() {
        if (upstreamBytes.isEmpty()) return;
        for (TrackedBytes.Account a : upstreamBytes) {
            upstreamBytes.remove(a);
            a.end();
        }
    }

    /** Whether the current exchange is no one's until its authentication starts ({@link #unauthenticated}). */
    boolean isUnauthenticated() {
        return unauthenticated;
    }

    /**
     * A copy of this context as it is now, for an exchange's record: the record keeps that
     * exchange's identity (its user, no one for one refused before its authentication, and its
     * client address) after the connection is another's, or another exchange's, however late a
     * tracker reads it.
     */
    ClientFlowContext snapshot() {
        return new ClientFlowContext(this);
    }

    /** See {@link #snapshot}: the parent's client details as they are now, and its fields. */
    private ClientFlowContext(ClientFlowContext from) {
        super(from);
        connectionFlow = from.connectionFlow;
        for (int i = 0; i < EXCHANGE_MARKS; i++) marks.set(i, from.marks.get(i));
        startNanos = from.startNanos;
        startMillis = from.startMillis;
        clientTlsStart = from.clientTlsStart;
        clientTlsEnd = from.clientTlsEnd;
        upstreamStatus = from.upstreamStatus;
        clientHello = from.clientHello;
        forwardedVia = from.forwardedVia;
        socksVersion = from.socksVersion;
        transparentQuic = from.transparentQuic;
        earlyData = from.earlyData;
        chunkedWithContentLength = from.chunkedWithContentLength;
        tunnelBackend = from.tunnelBackend;
        requestedBackend = from.requestedBackend;
        tunnelAgent = from.tunnelAgent;
        flags = from.flags;
        bytesReceived = from.bytesReceived;
        bytesSent = from.bytesSent;
        upstreamSent = from.upstreamSent;
        upstreamReceived = from.upstreamReceived;
        failure = from.failure;
        details = from.details;
        responseSource = from.responseSource;
        hookSource = from.hookSource;
        transportFailure = from.transportFailure;
        upstreamAddress = from.upstreamAddress;
        upstreamLocalAddress = from.upstreamLocalAddress;
        upstreamCluster = from.upstreamCluster;
        upstreamProtocol = from.upstreamProtocol;
        rewrittenPath = from.rewrittenPath;
        verifiedIdentity = from.verifiedIdentity;
        upstreamSslSession = from.upstreamSslSession;
        localAddress = from.localAddress;
        directClientAddress = from.directClientAddress;
        proxyProtocolDestination = from.proxyProtocolDestination;
        derivedClientAddress = from.derivedClientAddress;
        principal = from.principal;
        trace = from.trace;
        destinationAllowance = from.destinationAllowance;
        // Its own details, copied: not the connection's object, which the next exchange's
        // authentication and filters change.
        ClientDetails details = from.getClientDetails();
        ClientDetails own = new ClientDetails();
        if (details != null) {
            own.setClientAddress(details.getClientAddress());
            own.setUserName(details.getUserName());
        }
        exchangeDetails = own;
        unauthenticated = from.unauthenticated;
        // Its client addresses as they are now: not the connection's, which a later exchange's
        // trusted hop changes.
        derivedClientAddress = from.getClientAddress();
        directClientAddress = from.getDirectClientAddress();
        // Its script totals as they are now: the connection's next exchange starts its own.
        scriptsAtSnapshot = from.scriptStatsNow();
    }

    /** A snapshot's script totals ({@link #snapshot}); null for a live context, which reads the exchange's. */
    private org.microproxy.ScriptUsage scriptsAtSnapshot;

    @Override
    public org.microproxy.ScriptUsage scriptStats() {
        org.microproxy.ScriptUsage frozen = scriptsAtSnapshot;
        return frozen != null ? frozen : super.scriptStats();
    }

    /**
     * The current exchange's authentication starts: its user is the connection's again, which the
     * authenticator sees and then sets.
     */
    void authenticated() {
        if (!unauthenticated) return;
        if (ownStream) {
            // (A stream's own: its authentication, if any, gives it its user.)
            unauthenticated = false;
            return;
        }
        // (Its details are the connection's again, which the authentication set.)
        exchangeDetails = null;
        unauthenticated = false;
    }

    /** Forgets the previous exchange: the first byte of a new request has arrived. */
    void startExchange() {
        for (int i = 0; i < EXCHANGE_MARKS; i++) marks.set(i, 0L);
        upstreamStatus = 0;
        chunkedWithContentLength = false;
        noServerFiles = false;
        tunnelBackend = null;
        requestedBackend = null;
        tunnelAgent = null;
        filterConfigs = null;
        filterConfigsFixed = false;
        synchronized (this) {
            arrivingRoute = null;
            arrivedOn = RouteTable.Arrival.NONE;
        }
        exchangeDetails = null;
        relayed = false;
        unauthenticated = false;
        // (A stream's own flow starts no one's, never the connection's.)
        if (ownStream) unauthenticated();
        FLAGS.setVolatile(this, 0L);
        BYTES_RECEIVED.setVolatile(this, 0L);
        BYTES_SENT.setVolatile(this, 0L);
        UPSTREAM_SENT.setVolatile(this, 0L);
        UPSTREAM_RECEIVED.setVolatile(this, 0L);
        failure = null;
        details = null;
        responseSource = null;
        hookSource = null;
        transportFailure = null;
        upstreamAddress = null;
        upstreamLocalAddress = null;
        upstreamCluster = null;
        upstreamProtocol = null;
        rewrittenPath = null;
        verifiedIdentity = null;
        upstreamSslSession = null;
        resetScriptStats();
        trace = FlowTrace.NONE;
        destinationAllowance = DestinationPolicy.Allowance.NONE;
        sharedCacheUrls = null;
        reached = null;
        destinationDenied = false;
        ownUpstream = false;
        responseEndedByConnection = false;
        startMillis = System.currentTimeMillis();
        startNanos = now();
    }

    void destinationAllowance(DestinationPolicy.Allowance allowance) {
        destinationAllowance = allowance;
    }

    @Override
    public DestinationPolicy.Allowance getDestinationAllowance() {
        return destinationAllowance;
    }

    /** Says whether the proxy may have several users ({@link #mayHaveOtherUsers}). */
    void otherUsers(boolean several) {
        otherUsers = several;
    }

    @Override
    public boolean mayHaveOtherUsers() {
        return otherUsers;
    }

    void responseEndedByConnection(boolean ended) {
        responseEndedByConnection = ended;
    }

    @Override
    public boolean isResponseEndedByConnection() {
        return responseEndedByConnection;
    }

    /** Its filters gave the exchange an upstream of its own ({@link #hasOwnUpstream}). */
    void ownUpstream() {
        ownUpstream = true;
    }

    @Override
    public boolean hasOwnUpstream() {
        return ownUpstream;
    }

    /** The destination policy, or the credential's binding, refused a destination of the exchange. */
    void destinationDenied() {
        destinationDenied = true;
    }

    /** Where an exchange's requests go ({@link #getServerAuthority}, {@link #isServerVerified}). */
    interface Reached {
        String authority(HttpRequest request);

        boolean verified(HttpRequest request);
    }

    void reached(Reached reached) {
        this.reached = reached;
    }

    @Override
    public java.util.Optional<String> getServerAuthority(HttpRequest request) {
        Reached r = reached;
        return r == null ? java.util.Optional.empty() : java.util.Optional.ofNullable(r.authority(request));
    }

    @Override
    public boolean isServerVerified(HttpRequest request) {
        Reached r = reached;
        return r != null && r.verified(request);
    }

    /** Says how the exchange's requests are kept for others ({@link #sharedCacheUrl}); null for not at all. */
    void sharedCacheUrls(java.util.function.Function<HttpRequest, String> urls) {
        sharedCacheUrls = urls;
    }

    /** Forgets what an exchange that is over gave it to ask, unless the next one has given it other ones. */
    void forget(java.util.function.Function<HttpRequest, String> urls, Reached server) {
        if (sharedCacheUrls == urls) sharedCacheUrls = null;
        if (reached == server) reached = null;
    }

    /** (For this package.) */
    @Override
    protected String ownUrl(HttpRequest request) {
        return super.ownUrl(request);
    }

    @Override
    public java.util.Optional<String> sharedCacheUrl(HttpRequest request) {
        if (destinationDenied) return java.util.Optional.empty();
        java.util.function.Function<HttpRequest, String> urls = sharedCacheUrls;
        return urls == null ? java.util.Optional.empty() : java.util.Optional.ofNullable(urls.apply(request));
    }

    /** Records that phase {@code mark} happened now. */
    void mark(int mark) {
        marks.set(mark, now());
    }

    /** When phase {@code mark} happened ({@link System#nanoTime()}), or 0 if it has not. */
    long markNanos(int mark) {
        return marks.get(mark);
    }

    /** Records that phase {@code mark} happened now, unless it already has (it began earlier). */
    void markFirst(int mark) {
        marks.compareAndSet(mark, 0L, now());
    }

    void clientTlsStarted() {
        clientTlsStart = now();
        clientTlsEnd = 0;
    }

    void clientTlsFinished() {
        clientTlsEnd = now();
    }

    /**
     * Records the ClientHello the client connection's session started with; for a stream's
     * context, the one that started the session inside the stream (an intercepted {@code CONNECT}
     * stream), which the stream's exchange sees rather than its connection's.
     */
    void clientHello(ClientHello hello) {
        clientHello = hello;
    }

    @Override
    public ClientHello getClientHello() {
        ClientHello own = clientHello;
        return own != null || connectionFlow == null ? own : connectionFlow.getClientHello();
    }

    /**
     * The ClientHello recorded for this context itself: for a stream's, the one read in the
     * stream's tunnel, never its connection's; null if none was.
     */
    ClientHello ownClientHello() {
        return clientHello;
    }

    void upstreamStatus(int status) {
        upstreamStatus = status;
    }

    /** The status of the server's final response, or 0 for none; without an {@link OptionalInt}. */
    int upstreamStatusCode() {
        return upstreamStatus;
    }

    @Override
    public OptionalInt upstreamStatus() {
        int status = upstreamStatus;
        return status == 0 ? OptionalInt.empty() : OptionalInt.of(status);
    }

    /** The client's proxy ({@code host:port}) the current exchange is forwarded through, or null. */
    void forwardedVia(String proxy) {
        forwardedVia = proxy;
    }

    @Override
    public Optional<String> forwardedVia() {
        return Optional.ofNullable(forwardedVia);
    }

    /** Records that the client connection began with a SOCKS handshake of {@code version}. */
    void socksVersion(int version) {
        socksVersion = version;
    }

    @Override
    public OptionalInt socksVersion() {
        int version = socksVersion;
        if (version == 0 && connectionFlow != null) return connectionFlow.socksVersion();
        return version == 0 ? OptionalInt.empty() : OptionalInt.of(version);
    }

    /** Records that the client connection is a QUIC flow of the transparent QUIC listener. */
    void transparentQuic() {
        transparentQuic = true;
    }

    @Override
    public boolean isTransparentQuic() {
        return transparentQuic || (connectionFlow != null && connectionFlow.isTransparentQuic());
    }

    /** Records that this stream's request arrived as 0-RTT early data. */
    void earlyData() {
        earlyData = true;
    }

    @Override
    public boolean isEarlyData() {
        return earlyData;
    }

    /** Records that the request had both framings, and its {@code Content-Length} was dropped. */
    void chunkedWithContentLength() {
        chunkedWithContentLength = true;
    }

    @Override
    public boolean isChunkedWithContentLength() {
        return chunkedWithContentLength;
    }

    /** Records the reverse-tunnel backend of the current exchange. */
    void tunnelBackend(String backend) {
        tunnelBackend = backend;
    }

    @Override
    public Optional<String> tunnelBackend() {
        return Optional.ofNullable(tunnelBackend);
    }

    @Override
    public void requestTunnelBackend(String backend) {
        // (The name left out of the message: it may come from the request.)
        if (backend != null && !TunnelPrincipal.isValidBackend(backend)) {
            throw new IllegalArgumentException("the backend asked for is not a valid backend name (1 to 63 of a-z,"
                    + " 0-9, '-' and '_', starting with a letter or digit)");
        }
        requestedBackend = backend;
    }

    @Override
    public Optional<String> requestedTunnelBackend() {
        return Optional.ofNullable(requestedBackend);
    }

    @Override
    public <T> void setFilterConfig(Class<T> type, T config) {
        checkFilterConfig(type, config);
        synchronized (this) {
            if (filterConfigsFixed) {
                throw new IllegalStateException("filter configs are set while the exchange's filters are made"
                        + " (HttpFiltersSource.filterRequest), not after");
            }
            java.util.Map<Class<?>, Object> configs = filterConfigs;
            if (config == null) {
                if (configs != null) configs.remove(type);
                return;
            }
            if (configs == null) filterConfigs = configs = new java.util.concurrent.ConcurrentHashMap<>();
            configs.put(type, config);
        }
    }

    @Override
    public <T> Optional<T> filterConfig(Class<T> type) {
        java.util.Objects.requireNonNull(type, "type");
        java.util.Map<Class<?>, Object> configs = filterConfigs;
        return configs == null ? Optional.empty() : Optional.ofNullable(type.cast(configs.get(type)));
    }

    /** Forgets the filter configs of an earlier exchange: the current one's filters are about to be made. */
    void openFilterConfigs() {
        synchronized (this) {
            filterConfigs = null;
            filterConfigsFixed = false;
            arrivingRoute = null;
            arrivedOn = RouteTable.Arrival.NONE;
        }
    }

    /** Fixes the current exchange's filter configs: its filters are made. */
    void fixFilterConfigs() {
        synchronized (this) {
            filterConfigsFixed = true;
        }
    }

    /** Where {@link #reverseRoute} looks, for the current exchange: null for no routes. */
    synchronized void arrivingRoute(java.util.function.Supplier<RouteTable.Arrival> route) {
        arrivingRoute = route;
        arrivedOn = RouteTable.Arrival.NONE;
    }

    /** The current exchange's arriving route, looked for once (which lets the request copy go). */
    private synchronized RouteTable.Arrival arrival() {
        if (arrivingRoute != null) {
            arrivedOn = arrivingRoute.get();
            arrivingRoute = null;
        }
        return arrivedOn;
    }

    @Override
    public Optional<org.microproxy.ReverseRoutes.Route> reverseRoute() {
        return Optional.ofNullable(arrival().route());
    }

    @Override
    public boolean reverseRouteRefused() {
        return arrival().refused();
    }

    /** Records the agent whose tunnel carries the current exchange. */
    void tunnelAgent(String agent) {
        tunnelAgent = agent;
    }

    /**
     * Gives the current exchange client details of its own, with the
     * connection's client address and {@code user}, until the next exchange starts: the user its
     * filters and scripts set ({@link ClientDetails#setUserName}) stays the exchange's, not a later
     * one's on the connection, nor another stream's, which share the connection's details.
     *
     * @param user the user the authenticator accepted for the exchange, or null
     */
    void exchangeUser(String user) {
        ClientDetails own = new ClientDetails();
        own.setClientAddress(super.getClientDetails().getClientAddress());
        own.setUserName(user);
        exchangeDetails = own;
    }

    /** Whether the exchange is a relay's. */
    private volatile boolean relayed;

    void relayed() {
        relayed = true;
    }

    @Override
    public boolean hasRelayedUser() {
        if (!relayed) return false;
        String user = getClientDetails().getUserName();
        return user != null && !user.isEmpty();
    }

    /** {@link #exchangeUser}, unless the exchange has details of its own. */
    void ownUser(String user) {
        if (exchangeDetails == null) exchangeUser(user);
    }

    /** The current exchange's own client details ({@link #exchangeUser}), else the connection's. */
    @Override
    public ClientDetails getClientDetails() {
        ClientDetails own = exchangeDetails;
        return own != null ? own : super.getClientDetails();
    }

    @Override
    public Optional<String> tunnelAgent() {
        return Optional.ofNullable(tunnelAgent);
    }

    /** Records that the exchange failed with {@code failure}, and the flag and details it means. */
    void failure(ProxyFailure failure) {
        this.failure = failure;
        // A client that reset its stream made the server connection fail: the reset says why.
        if (hasResponseFlag(ResponseFlag.DOWNSTREAM_REMOTE_RESET)) return;
        // So did the proxy, cutting the exchange off at its connection's drain_timeout (DT).
        if (hasResponseFlag(ResponseFlag.DURATION_TIMEOUT)) return;
        details = "proxy_failure:" + failureKind(failure);
        String refused = InvertingProxyExchange.RefusedAnswer.detailsOf(failure);
        if (refused != null) details = refused;
        else if (noServerFiles && failure instanceof ProxyFailure.NoConnectionAvailable) details = NoServerFiles.DETAILS;
        switch (failure) {
            case ProxyFailure.UnresolvedHost f -> addResponseFlag(ResponseFlag.DNS_RESOLUTION_FAILED);
            case ProxyFailure.ConnectFailed f -> addResponseFlag(ResponseFlag.UPSTREAM_CONNECTION_FAILURE);
            case ProxyFailure.TlsFailed f -> {
                addResponseFlag(ResponseFlag.UPSTREAM_CONNECTION_FAILURE);
                if (transportFailure == null && f.cause() != null) transportFailure = tlsReason(f.cause());
            }
            case ProxyFailure.ServerTimeout f -> addResponseFlag(ResponseFlag.UPSTREAM_REQUEST_TIMEOUT);
            case ProxyFailure.BadServerResponse f -> addResponseFlag(serverClosedEarly(f.cause())
                    ? ResponseFlag.UPSTREAM_CONNECTION_TERMINATION : ResponseFlag.UPSTREAM_PROTOCOL_ERROR);
            case ProxyFailure.NoRoute f -> addResponseFlag(ResponseFlag.NO_ROUTE_FOUND);
            case ProxyFailure.NoConnectionAvailable f -> addResponseFlag(ResponseFlag.UPSTREAM_OVERFLOW);
            case ProxyFailure.NoTunnelAgent f -> addResponseFlag(ResponseFlag.NO_HEALTHY_UPSTREAM);
            case ProxyFailure.NoHealthyUpstream f -> addResponseFlag(ResponseFlag.NO_HEALTHY_UPSTREAM);
            case ProxyFailure.UnknownBackend f -> addResponseFlag(ResponseFlag.NO_ROUTE_FOUND);
            case ProxyFailure.BadRequest f -> addResponseFlag(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
            case ProxyFailure.RequestTooLarge f -> addResponseFlag(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
            case ProxyFailure.DestinationDenied f -> addResponseFlag(ResponseFlag.NO_ROUTE_FOUND);
        }
    }

    /**
     * Records that the client of an intercepted {@code CONNECT}, answered already, did not complete
     * its TLS handshake: {@code SI} when it stopped in it until a timeout (the handshake's, or the idle
     * one), else {@code DC}, as for a client that leaves otherwise. No flag of the server's, nor its
     * {@code %UPSTREAM_TRANSPORT_FAILURE_REASON%}; a failure of the server's before it stays the exchange's.
     * The failure is never without the details, which alone tell it from the server's.
     */
    void clientTlsFailed(ProxyFailure.TlsFailed failure) {
        // (As above: a reset stream, or the proxy's drain_timeout, says why.)
        if (hasResponseFlag(ResponseFlag.DOWNSTREAM_REMOTE_RESET) || hasResponseFlag(ResponseFlag.DURATION_TIMEOUT)) return;
        if (this.failure == null) {
            this.failure = failure;
            details = "downstream_tls_failed";
        }
        addResponseFlag(failure.cause() instanceof java.net.SocketTimeoutException ? ResponseFlag.STREAM_IDLE_TIMEOUT
                : ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION);
    }

    /** The snake_case name of a failure's kind, as the details and scripts show it. */
    static String failureKind(ProxyFailure failure) {
        return switch (failure) {
            case ProxyFailure.UnresolvedHost f -> "unresolved_host";
            case ProxyFailure.ConnectFailed f -> "connect_failed";
            case ProxyFailure.TlsFailed f -> "tls_failed";
            case ProxyFailure.ServerTimeout f -> "server_timeout";
            case ProxyFailure.BadServerResponse f -> "bad_server_response";
            case ProxyFailure.NoRoute f -> "no_route";
            case ProxyFailure.NoConnectionAvailable f -> "no_connection_available";
            case ProxyFailure.NoTunnelAgent f -> "no_tunnel_agent";
            case ProxyFailure.NoHealthyUpstream f -> "no_healthy_upstream";
            case ProxyFailure.UnknownBackend f -> "unknown_backend";
            case ProxyFailure.BadRequest f -> "bad_request";
            case ProxyFailure.RequestTooLarge f -> "request_too_large";
            case ProxyFailure.DestinationDenied f -> "destination_denied";
        };
    }

    /**
     * Whether a failed response means the server closed the connection before the response head
     * was complete ({@code UC}), rather than sending something malformed ({@code UPE}).
     */
    static boolean serverClosedEarly(Throwable cause) {
        for (Throwable t = cause; t != null; t = t.getCause() == t ? null : t.getCause()) {
            if (t instanceof java.io.EOFException || t instanceof java.net.SocketException) return true;
            String message = t.getMessage();
            if (message != null && (message.contains("closed") || message.contains("ended before"))) return true;
        }
        return false;
    }

    /** A short reason for a transport failure: the innermost cause's message, or its class. */
    static String reason(Throwable cause) {
        Throwable t = cause;
        while (t.getCause() != null && t.getCause() != t) t = t.getCause();
        String message = t.getMessage();
        return message != null && !message.isBlank() ? message : t.getClass().getSimpleName();
    }

    @Override
    public Optional<ProxyFailure> failure() {
        return Optional.ofNullable(failure);
    }

    /** The failure, or null; without an {@link Optional}. */
    ProxyFailure failureOrNull() {
        return failure;
    }

    @Override
    public void addResponseFlag(ResponseFlag flag) {
        FLAGS.getAndBitwiseOr(this, 1L << flag.ordinal());
    }

    /** Takes {@code flag} off the current exchange's flags: it was an attempt's, and the exchange goes on. */
    void removeResponseFlag(ResponseFlag flag) {
        FLAGS.getAndBitwiseAnd(this, ~(1L << flag.ordinal()));
    }

    /** Whether {@code flag} has been added for the current exchange. */
    boolean hasResponseFlag(ResponseFlag flag) {
        return ((long) FLAGS.getVolatile(this) & (1L << flag.ordinal())) != 0;
    }

    /** The response flags of the current exchange, one bit per {@link ResponseFlag} ordinal; without a set. */
    long responseFlagBits() {
        return (long) FLAGS.getVolatile(this);
    }

    /** Whether any response flag has been added for the current exchange. */
    boolean hasResponseFlags() {
        return (long) FLAGS.getVolatile(this) != 0;
    }

    @Override
    public EnumSet<ResponseFlag> responseFlags() {
        long bits = (long) FLAGS.getVolatile(this);
        EnumSet<ResponseFlag> set = EnumSet.noneOf(ResponseFlag.class);
        for (int i = 0; bits != 0 && i < FLAG_VALUES.length; i++, bits >>>= 1) {
            if ((bits & 1) != 0) set.add(FLAG_VALUES[i]);
        }
        return set;
    }

    @Override
    public void setResponseCodeDetails(String details) {
        this.details = details;
    }

    /** Sets the details unless some were set already. */
    void defaultResponseCodeDetails(String details) {
        if (this.details == null) this.details = details;
    }

    /** Records where the response sent to the client came from. */
    void responseSource(ResponseSource source) {
        responseSource = source;
    }

    /** Records where the response about to be handed to the response hooks came from. */
    void hookSource(ResponseSource source) {
        hookSource = source;
    }

    @Override
    public Optional<ResponseSource> responseSource() {
        ResponseSource sent = responseSource;
        return Optional.ofNullable(sent != null ? sent : hookSource);
    }

    @Override
    public Optional<String> responseCodeDetails() {
        String own = details;
        if (own != null) return Optional.of(own);
        ResponseSource source = responseSource;
        return source == null ? Optional.empty() : Optional.of(details(source));
    }

    /** The details of a response from {@code source}, when nothing more particular is known. */
    static String details(ResponseSource source) {
        return switch (source) {
            case SERVER -> "via_upstream";
            case PROXY -> "proxy";
            case FILTER -> "filter";
            case CACHE -> "cache";
            case REPLAY -> "replay";
        };
    }

    /** Records why the TLS handshake with the server failed. */
    void transportFailure(Throwable cause) {
        transportFailure = tlsReason(cause);
    }

    /** Forgets a TLS failure of an earlier attempt: a later one connected. */
    void clearTransportFailure() {
        transportFailure = null;
    }

    /**
     * Why a TLS handshake failed, for {@code %UPSTREAM_TRANSPORT_FAILURE_REASON%}: its class
     * ({@link ProxyFailure.TlsFailed.Reason#code()}), then the innermost cause's message, as in
     * {@code certificate_revoked: Certificate has been revoked, ...}.
     */
    static String tlsReason(Throwable cause) {
        return ProxyFailure.TlsFailed.Reason.of(cause).code() + ": " + reason(cause);
    }

    String transportFailure() {
        return transportFailure;
    }

    /** Records the server connection the exchange uses. */
    void trace(FlowTrace trace) {
        this.trace = trace;
    }

    @Override
    public FlowTrace trace() {
        return trace;
    }

    void upstream(InetSocketAddress address, InetSocketAddress local, String cluster, SSLSession session) {
        upstreamAddress = address;
        upstreamLocalAddress = local;
        upstreamCluster = cluster;
        upstreamSslSession = session;
    }

    InetSocketAddress upstreamAddress() {
        return upstreamAddress;
    }

    InetSocketAddress upstreamLocalAddress() {
        return upstreamLocalAddress;
    }

    String upstreamCluster() {
        return upstreamCluster;
    }

    /** Records the protocol spoken to the upstream ({@link org.microproxy.FlowRecord#upstreamProtocol()}). */
    void upstreamProtocol(String protocol) {
        upstreamProtocol = protocol;
    }

    String upstreamProtocol() {
        return upstreamProtocol;
    }

    /** Says who sent the exchange's request, once a token of it is verified ({@link JwtAuthentication}); null for no one. */
    void verifiedIdentity(org.microproxy.VerifiedIdentity identity) {
        verifiedIdentity = identity;
    }

    @Override
    public Optional<org.microproxy.VerifiedIdentity> verifiedIdentity() {
        return Optional.ofNullable(verifiedIdentity);
    }

    /** Records the path a route gave the request ({@link org.microproxy.FlowRecord#rewrittenPath()}). */
    void rewrittenPath(String path) {
        rewrittenPath = path;
    }

    String rewrittenPath() {
        return rewrittenPath;
    }

    SSLSession upstreamSslSession() {
        return upstreamSslSession;
    }

    /** Records the proxy's end of the client connection. */
    void localAddress(InetSocketAddress address) {
        localAddress = address;
    }

    InetSocketAddress localAddress() {
        return localAddress;
    }

    @Override
    public InetSocketAddress getLocalAddress() {
        return localAddress;
    }

    /** Records the destination of the PROXY header the client connection started with. */
    void proxyProtocolDestination(InetSocketAddress address) {
        proxyProtocolDestination = address;
    }

    @Override
    public InetSocketAddress getProxyProtocolDestinationAddress() {
        return proxyProtocolDestination;
    }

    /** Records the certificate the client presented to the listener; null for none. */
    void clientCertificate(X509Certificate certificate) {
        clientCertificate = certificate;
    }

    /** The certificate recorded for the client connection by {@link #clientCertificate}, or null. */
    X509Certificate listenerClientCertificate() {
        return ((ClientFlowContext) getConnectionContext()).clientCertificate;
    }

    @Override
    public X509Certificate getClientCertificate() {
        X509Certificate intercepted = super.getClientCertificate();
        return intercepted != null ? intercepted : listenerClientCertificate();
    }

    /** Records the TCP peer of a client connection whose PROXY header named another client. */
    void directClientAddress(InetSocketAddress address) {
        directClientAddress = address;
    }

    /** The TCP peer recorded by {@link #directClientAddress(InetSocketAddress)}, or null. */
    InetSocketAddress directClientAddressOrNull() {
        return directClientAddress;
    }

    @Override
    public InetSocketAddress getDirectClientAddress() {
        InetSocketAddress direct = directClientAddress;
        if (direct != null) return direct;
        return connectionFlow != null ? connectionFlow.getDirectClientAddress() : super.getClientAddress();
    }

    /** The client address of the exchange: the one a trusted hop's header gave it ({@link #derivedClientAddress}), else the connection's. */
    @Override
    public InetSocketAddress getClientAddress() {
        InetSocketAddress derived = derivedClientAddress;
        if (derived != null) return derived;
        // A stream of an intercepted session has the client of the CONNECT that opened the session.
        return connectionFlow != null ? connectionFlow.getClientAddress() : super.getClientAddress();
    }

    /** The address of the client connection (the PROXY header's source when it had one), whatever a trusted hop's header says of an exchange. */
    InetSocketAddress connectionClientAddress() {
        return super.getClientAddress();
    }

    /** Records the client address derived from a trusted hop's headers for the exchange now starting, or null for none. */
    void derivedClientAddress(InetSocketAddress address) {
        derivedClientAddress = address;
    }

    /** The address recorded by {@link #derivedClientAddress(InetSocketAddress)}, or null. */
    InetSocketAddress derivedClientAddressOrNull() {
        return derivedClientAddress;
    }

    /** Records the fields set for the exchange now starting ({@link ForwardedHeaders}). */
    void forwardedFields(java.util.Map<String, org.microproxy.ForwardedField> fields) {
        forwardedFields = fields;
    }

    @Override
    public java.util.Map<String, org.microproxy.ForwardedField> getForwardedFields() {
        return java.util.Collections.unmodifiableMap(forwardedFields);
    }

    /** Records the credential the client authenticated with, or null when it did not. */
    void principal(String principal) {
        this.principal = principal;
    }

    /** {@return the credential the client authenticated with, or null; a stream of a session has its connection's} */
    String principal() {
        if (unauthenticated) return null;
        String own = principal;
        return own != null || connectionFlow == null ? own : connectionFlow.principal();
    }

    void addBytesReceived(long n) {
        BYTES_RECEIVED.getAndAdd(this, n);
    }

    void addBytesSent(long n) {
        BYTES_SENT.getAndAdd(this, n);
    }

    void addUpstreamSent(long n) {
        UPSTREAM_SENT.getAndAdd(this, n);
    }

    void addUpstreamReceived(long n) {
        UPSTREAM_RECEIVED.getAndAdd(this, n);
    }

    long bytesReceived() {
        return (long) BYTES_RECEIVED.getVolatile(this);
    }

    long bytesSent() {
        return (long) BYTES_SENT.getVolatile(this);
    }

    long upstreamSent() {
        return (long) UPSTREAM_SENT.getVolatile(this);
    }

    long upstreamReceived() {
        return (long) UPSTREAM_RECEIVED.getVolatile(this);
    }

    /** When the current exchange started ({@link System#nanoTime()}), or 0 before the first. */
    long startNanos() {
        return startNanos;
    }

    /** When the current exchange started (wall clock), or 0 before the first. */
    long startMillis() {
        return startMillis;
    }

    @Override
    public FlowTimings timings() {
        long start = startNanos;
        if (start == 0) {
            return FlowTimings.NONE;
        }
        long tls = clientTlsStart == 0 || clientTlsEnd == 0 ? -1 : clientTlsEnd - clientTlsStart;
        return new FlowTimings(startMillis, offset(DNS_START, start), offset(DNS_END, start),
                offset(CONNECT_START, start), offset(CONNECT_END, start), offset(TLS_START, start),
                offset(TLS_END, start), offset(REQUEST_SENT, start), offset(FIRST_RESPONSE_BYTE, start),
                offset(RESPONSE_COMPLETE, start), tls);
    }

    private long offset(int mark, long start) {
        long at = marks.get(mark);
        return at == 0 ? -1 : Math.max(0, at - start);
    }

    /** {@link System#nanoTime()}, never 0 (which means "not yet"). */
    static long now() {
        long t = System.nanoTime();
        return t == 0 ? 1 : t;
    }
}

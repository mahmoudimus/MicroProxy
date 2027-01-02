package org.microproxy.impl;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.locks.ReentrantLock;
import org.microproxy.stats.Counter;
import org.microproxy.stats.Gauge;
import org.microproxy.stats.Histogram;
import org.microproxy.stats.StatsRegistry;

/**
 * The proxy's per-protocol and per-hook metrics, which {@link ProxyStats} holds: HTTP/2 and HTTP/3
 * codec stats by direction, QUIC connections by scope, transparent QUIC flows, SOCKS, MASQUE,
 * tunnels, reverse tunnels, WebSockets and the hooks. Like the rest of the proxy's metrics they
 * are resolved once, when the proxy starts (a reverse tunnel's backend's when first met), and kept
 * in fields; with metrics off every one is a no-op.
 *
 * <p>Nothing here needs the optional codec or QUIC modules; the QUIC connections' stats are
 * {@link QuicStats}', which only HTTP/3 code loads.
 */
final class ProtocolStats {

    private ProtocolStats() {}

    // ---------------------------------------------------------------------------------------
    // http2.<direction>.*
    // ---------------------------------------------------------------------------------------

    /** {@code http2.<direction>.*}: an HTTP/2 codec's events, as Envoy's {@code http2.*} codec stats count them. */
    static final class Http2Stats {
        final Counter rxReset;
        final Counter txReset;
        final Counter goawaySent;
        final Counter goawayReceived;
        final Gauge streamsActive;
        final Counter headerOverflow;
        final Counter headersCbNoStream;
        final Counter emptyFramesFlood;
        final Counter priorityFramesFlood;
        final Counter windowUpdateFramesFlood;
        final Counter rapidResetFlood;
        final Counter outboundControlFlood;
        final Counter rxMessagingError;
        final Counter trailers;
        final Counter txFlushTimeout;
        final Counter settingsTimeout;
        final Counter streamFlowControlBlocked;
        final Counter connectionFlowControlBlocked;
        final Counter coalescedStreams;
        final Counter misdirectedRetry;

        Http2Stats(StatsRegistry registry, String direction) {
            String p = "http2." + direction + ".";
            rxReset = registry.counter(p + "rx_reset", "RST_STREAM frames received");
            txReset = registry.counter(p + "tx_reset", "RST_STREAM frames sent");
            goawaySent = registry.counter(p + "goaway_sent", "GOAWAY frames sent");
            goawayReceived = registry.counter(p + "goaway_received", "GOAWAY frames received");
            streamsActive = registry.gauge(p + "streams_active", "Streams open");
            headerOverflow = registry.counter(p + "header_overflow", "Header lists over SETTINGS_MAX_HEADER_LIST_SIZE");
            headersCbNoStream = registry.counter(p + "headers_cb_no_stream", "HEADERS for a stream already closed");
            emptyFramesFlood = registry.counter(p + "inbound_empty_frames_flood",
                    "Connections closed for too many empty DATA frames or trailers");
            priorityFramesFlood = registry.counter(p + "inbound_priority_frames_flood",
                    "Connections closed for too many PRIORITY and RST_STREAM frames");
            windowUpdateFramesFlood = registry.counter(p + "inbound_window_update_frames_flood",
                    "Connections closed for too many WINDOW_UPDATE frames");
            rapidResetFlood = registry.counter(p + "inbound_rapid_reset_flood",
                    "Connections closed for too many streams reset or refused before their response (Rapid Reset)");
            outboundControlFlood = registry.counter(p + "outbound_control_flood",
                    "Connections closed for too many PING or SETTINGS frames, or for too many answers left unread");
            rxMessagingError = registry.counter(p + "rx_messaging_error", "Malformed frames, header blocks or messages received");
            trailers = registry.counter(p + "trailers", "Trailers received");
            txFlushTimeout = registry.counter(p + "tx_flush_timeout", "Connections closed because writes made no progress");
            settingsTimeout = registry.counter(p + "settings_timeout", "Connections closed because SETTINGS went unacknowledged");
            streamFlowControlBlocked = registry.counter(p + "stream_flow_control_blocked",
                    "Times DATA waited for a stream's send window");
            connectionFlowControlBlocked = registry.counter(p + "connection_flow_control_blocked",
                    "Times DATA waited for the connection's send window");
            if (direction.equals("upstream")) {
                coalescedStreams = registry.counter(p + "coalesced_streams",
                        "Streams opened on a connection made for another server name (connection coalescing)");
                misdirectedRetry = registry.counter(p + "misdirected_421_retry",
                        "Requests answered 421 Misdirected Request on a coalesced connection and sent again on one of their own");
            } else {
                coalescedStreams = StatsRegistry.NOOP.counter("none");
                misdirectedRetry = StatsRegistry.NOOP.counter("none");
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // http3.<direction>.*
    // ---------------------------------------------------------------------------------------

    /** {@code http3.<direction>.*}: an HTTP/3 codec's events. */
    static final class Http3Stats {
        final Counter rxReset;
        final Counter txReset;
        final Counter goawaySent;
        final Counter goawayReceived;
        final Gauge streamsActive;
        final Counter qpackBlockedStreams;
        final Counter qpackDecoderErrors;
        final Counter unknownFrames;
        final Counter unknownStreamTypes;
        final Counter earlyDataRequests;
        final Counter tooEarly;
        final Counter tcpFallback;

        Http3Stats(StatsRegistry registry, String direction) {
            String p = "http3." + direction + ".";
            rxReset = registry.counter(p + "rx_reset", "Request streams the peer reset");
            txReset = registry.counter(p + "tx_reset", "Request streams the proxy reset");
            goawaySent = registry.counter(p + "goaway_sent", "GOAWAY frames sent");
            goawayReceived = registry.counter(p + "goaway_received", "GOAWAY frames received");
            streamsActive = registry.gauge(p + "streams_active", "Request streams open");
            qpackBlockedStreams = registry.counter(p + "qpack_blocked_streams",
                    "Field sections that waited for the QPACK encoder stream");
            qpackDecoderErrors = registry.counter(p + "qpack_decoder_errors", "Field sections QPACK could not decode");
            unknownFrames = registry.counter(p + "unknown_frames", "Frames of unknown types, and empty ones, received");
            unknownStreamTypes = registry.counter(p + "unknown_stream_types", "Unidirectional streams of unknown types received");
            if (direction.equals("downstream")) {
                earlyDataRequests = registry.counter(p + "early_data_requests", "Requests that arrived in 0-RTT data");
                tooEarly = registry.counter(p + "too_early_425", "Requests in 0-RTT data answered 425 Too Early");
                tcpFallback = StatsRegistry.NOOP.counter("none");
            } else {
                earlyDataRequests = StatsRegistry.NOOP.counter("none");
                tooEarly = StatsRegistry.NOOP.counter("none");
                tcpFallback = registry.counter(p + "tcp_fallback",
                        "Requests to a server known to speak HTTP/3 that went over TCP (its handshake failed, recently or now, or it took no new streams)");
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // quic_transparent.*, masque.quic.*
    // ---------------------------------------------------------------------------------------

    /**
     * The flows of QUIC that reaches the proxy without being sent to it ({@link QuicFlows}): {@code
     * quic_transparent.*} for the transparent listener's, {@code masque.quic.*} for the QUIC inside
     * CONNECT-UDP flows.
     */
    static final class QuicFlowStats {
        final Gauge flowsActive;
        final Gauge pendingInitials;
        final Counter interceptedTotal;
        final Counter relayedTotal;
        final Counter droppedCap;
        final Counter droppedMalformed;
        final Counter droppedTimeout;
        final Counter droppedRefused;
        final Counter relayRxBytes;
        final Counter relayTxBytes;

        QuicFlowStats(StatsRegistry registry, String prefix) {
            String p = prefix + ".";
            flowsActive = registry.gauge(p + "flows_active", "Client flows known: pending, intercepted or relayed");
            pendingInitials = registry.gauge(p + "pending_initials", "Flows whose ClientHello is being read or decided on");
            interceptedTotal = registry.counter(p + "intercepted_total", "Flows intercepted (as HTTP/3, or stream by stream)");
            relayedTotal = registry.counter(p + "relayed_total", "Flows relayed untouched");
            String help = "Datagrams of client flows dropped, by reason";
            droppedCap = registry.counter(p + "dropped_initials.cap", help);
            droppedMalformed = registry.counter(p + "dropped_initials.malformed", help);
            droppedTimeout = registry.counter(p + "dropped_initials.timeout", help);
            droppedRefused = registry.counter(p + "dropped_initials.refused", help);
            relayRxBytes = registry.counter(p + "relay_rx_bytes_total", "Bytes relayed from clients to servers, counted when relays end");
            relayTxBytes = registry.counter(p + "relay_tx_bytes_total", "Bytes relayed from servers to clients, counted when relays end");
        }
    }

    // ---------------------------------------------------------------------------------------
    // socks.*
    // ---------------------------------------------------------------------------------------

    /** {@code socks.*}: SOCKS clients, their authentication and the replies they got. */
    static final class SocksStats {
        /** Reply names by SOCKS5 code, 0 to 8: the tags of {@code replies}. */
        private static final String[] REPLIES = {"succeeded", "general_failure", "not_allowed", "network_unreachable",
            "host_unreachable", "connection_refused", "ttl_expired", "command_not_supported", "address_type_not_supported"};

        final Counter connectionsV4;
        final Counter connectionsV5;
        final Counter authFailures;
        final Counter commandNotSupported;
        private final Counter[] replies = new Counter[REPLIES.length];

        SocksStats(StatsRegistry registry) {
            connectionsV4 = registry.counter("socks.v4.connections_total", "SOCKS clients, by version");
            connectionsV5 = registry.counter("socks.v5.connections_total", "SOCKS clients, by version");
            authFailures = registry.counter("socks.auth_failures", "SOCKS clients refused by authentication");
            commandNotSupported = registry.counter("socks.command_not_supported", "SOCKS requests for a command other than CONNECT");
            for (int i = 0; i < REPLIES.length; i++) {
                replies[i] = registry.counter("socks.replies." + REPLIES[i], "Replies to SOCKS requests, by SOCKS5 reply code");
            }
        }

        /** Counts a reply with SOCKS5 code {@code code} (a SOCKS4 client's is counted by the code it stands for). */
        void reply(int code) {
            replies[code >= 0 && code < replies.length ? code : 1].inc();
        }
    }

    // ---------------------------------------------------------------------------------------
    // destination.*
    // ---------------------------------------------------------------------------------------

    /** {@code destination.*}: what the destination policy ({@link org.microproxy.DestinationPolicy}) denied and allowed. */
    static final class DestinationStats {
        final Counter denied;
        private final java.util.Map<org.microproxy.DestinationPolicy.Reason, Counter> deniedBy =
                new java.util.EnumMap<>(org.microproxy.DestinationPolicy.Reason.class);
        final Counter allowedByOperator;
        final Counter allowedByExchange;

        DestinationStats(StatsRegistry registry) {
            this(registry, false);
        }

        /** @param groups whether there may be refusals for {@link org.microproxy.Groups}: without, these have no counters */
        DestinationStats(StatsRegistry registry, boolean groups) {
            denied = registry.counter("destination.denied", "Destinations the policy refused, by any reason");
            for (org.microproxy.DestinationPolicy.Reason reason : org.microproxy.DestinationPolicy.Reason.values()) {
                boolean ofGroups = reason == org.microproxy.DestinationPolicy.Reason.ANOTHER_GROUP
                        || reason == org.microproxy.DestinationPolicy.Reason.NOT_LISTED
                        || reason == org.microproxy.DestinationPolicy.Reason.NO_ANSWER;
                if (reason.denied() && (groups || !ofGroups)) {
                    deniedBy.put(reason, registry.counter("destination.denied." + reason.code(),
                            "Destinations the policy refused, by reason"));
                }
            }
            allowedByOperator = registry.counter("destination.allowed_by_operator",
                    "Connections to an internal destination that an allowance let through, the operator's or an exchange's");
            allowedByExchange = registry.counter("destination.allowed_by_exchange",
                    "Connections to an internal destination that a per-exchange allowance let through");
        }

        /** Counts a refusal. */
        void denied(org.microproxy.DestinationPolicy.Reason reason) {
            denied.inc();
            Counter byReason = deniedBy.get(reason);
            if (byReason != null) byReason.inc();
        }

        /** Counts a use of an allowance, which {@code reason} names. */
        void allowed(org.microproxy.DestinationPolicy.Reason reason) {
            allowedByOperator.inc();
            if (reason == org.microproxy.DestinationPolicy.Reason.ALLOWED_BY_EXCHANGE) allowedByExchange.inc();
        }
    }

    // ---------------------------------------------------------------------------------------
    // host.*
    // ---------------------------------------------------------------------------------------

    /** {@code host.*}: requests that named another host than the connection reaches ({@link HostConsistency}). */
    static final class HostStats {
        final Counter mismatch;
        private final java.util.Map<HostConsistency.Where, Counter> by = new java.util.EnumMap<>(HostConsistency.Where.class);

        HostStats(StatsRegistry registry) {
            this(registry, false);
        }

        /** @param groups whether connections may be {@link org.microproxy.Groups}': without, these have no counter */
        HostStats(StatsRegistry registry, boolean groups) {
            mismatch = registry.counter("host.mismatch", "Requests whose Host or :authority named another server than their connection reaches, by any cause");
            for (HostConsistency.Where where : HostConsistency.Where.values()) {
                if (where == HostConsistency.Where.GROUP && !groups) continue;
                by.put(where, registry.counter("host.mismatch." + where.code(),
                        "Requests whose Host or :authority named another server than their connection reaches, by where"));
            }
        }

        /** Counts a mismatch. */
        void mismatch(HostConsistency.Where where) {
            mismatch.inc();
            by.get(where).inc();
        }
    }

    // ---------------------------------------------------------------------------------------
    // masque.*
    // ---------------------------------------------------------------------------------------

    /** {@code masque.*}: CONNECT-UDP flows; their datagrams and bytes are counted when they end. */
    static final class MasqueStats {
        final Gauge flowsActive;
        final Counter flowsTotal;
        final Counter datagramsRx;
        final Counter datagramsTx;
        final Counter capsulesRx;
        final Counter capsulesTx;
        final Counter datagramsDropped;
        final Counter datagramsDroppedToTarget;
        final Counter datagramsDroppedToClient;
        final Counter rejectedLimit;
        final Counter rejectedPolicy;
        final Counter rxBytes;
        final Counter txBytes;
        final QuicFlowStats quic;

        MasqueStats(StatsRegistry registry) {
            flowsActive = registry.gauge("masque.udp_flows_active", "CONNECT-UDP flows open");
            flowsTotal = registry.counter("masque.udp_flows_total", "CONNECT-UDP flows accepted");
            datagramsRx = registry.counter("masque.datagrams_rx", "UDP payloads from clients, counted when flows end");
            datagramsTx = registry.counter("masque.datagrams_tx", "UDP payloads sent to clients, counted when flows end");
            capsulesRx = registry.counter("masque.capsules_rx", "DATAGRAM capsules from clients, counted when flows end");
            capsulesTx = registry.counter("masque.capsules_tx",
                    "DATAGRAM capsules sent to clients (for want of QUIC DATAGRAM frames), counted when flows end");
            datagramsDropped = registry.counter("masque.datagrams_dropped",
                    "Datagrams dropped because a flow's queue was full, counted when flows end");
            // The total by direction: they add up to datagrams_dropped. Flat names, not a tag, so
            // that the total keeps its own name and a sum is not counted twice.
            datagramsDroppedToTarget = registry.counter("masque.datagrams_dropped.to_target",
                    "Client datagrams dropped because a flow's queue toward the target was full, counted when flows end");
            datagramsDroppedToClient = registry.counter("masque.datagrams_dropped.to_client",
                    "Target datagrams dropped because a flow's queue toward the client was full, counted when flows end");
            rejectedLimit = registry.counter("masque.flow_rejected.limit", "CONNECT-UDP requests refused, by reason");
            rejectedPolicy = registry.counter("masque.flow_rejected.policy", "CONNECT-UDP requests refused, by reason");
            rxBytes = registry.counter("masque.rx_bytes_total", "UDP payload bytes from clients, counted when flows end");
            txBytes = registry.counter("masque.tx_bytes_total", "UDP payload bytes to clients, counted when flows end");
            quic = new QuicFlowStats(registry, "masque.quic");
        }
    }

    // ---------------------------------------------------------------------------------------
    // tunnel.*, websocket.*
    // ---------------------------------------------------------------------------------------

    /** {@code tunnel.*}: byte tunnels (CONNECT, and TLS relayed undecrypted), by kind. */
    static final class TunnelStats {
        final Gauge active;
        final Counter h1Connect;
        final Counter h2Connect;
        final Counter h3Connect;
        final Counter socks;
        final Counter forwarded;
        final Counter raw;
        final Counter rxBytes;
        final Counter txBytes;
        final Histogram durationMs;

        TunnelStats(StatsRegistry registry) {
            active = registry.gauge("tunnel.active", "Tunnels open");
            String help = "Tunnels opened, by kind";
            h1Connect = registry.counter("tunnel.h1_connect.total", help);
            h2Connect = registry.counter("tunnel.h2_connect.total", help);
            h3Connect = registry.counter("tunnel.h3_connect.total", help);
            socks = registry.counter("tunnel.socks.total", help);
            forwarded = registry.counter("tunnel.forwarded.total", help);
            raw = registry.counter("tunnel.raw.total", help);
            rxBytes = registry.counter("tunnel.rx_bytes_total", "Bytes relayed from clients, counted when tunnels close");
            txBytes = registry.counter("tunnel.tx_bytes_total", "Bytes relayed to clients, counted when tunnels close");
            durationMs = registry.histogram("tunnel.duration_ms", "Milliseconds tunnels were open");
        }
    }

    // ---------------------------------------------------------------------------------------
    // reverse_tunnel.<backend>.*
    // ---------------------------------------------------------------------------------------

    /**
     * {@code reverse_tunnel.<backend>.*}: one backend's reverse tunnels, as a relay ({@code
     * withRelay}) or an agent ({@code withAgent}) sees them. Not {@code tunnel.<backend>.*}:
     * {@code tunnel.*} are the byte tunnels ({@link TunnelStats}), whose second part is a kind
     * ({@code microproxy_tunnel_kind}).
     *
     * <p>A relay counts {@code cx_active}, {@code cx_total}, {@code rq_active}, {@code rq_total}
     * and {@code no_agent}; an agent {@code cx_active}, {@code cx_total} and {@code reconnects}.
     * The others are no-ops. The gauges are read from the tunnels when the stats are shown ({@link
     * ReverseTunnels.Live}), so they cannot drift from what the tunnels hold.
     */
    static final class ReverseTunnelStats {
        /** Counts nothing: a proxy without metrics. */
        static final ReverseTunnelStats NOOP = new ReverseTunnelStats();

        /** The backend in the stats' names ({@link org.microproxy.stats.TagExtractor#sanitize}), or {@code other}. */
        final String name;
        /** Tunnels opened: taken over by the relay, or served by the agent. */
        final Counter cxTotal;
        /** An agent's tunnels opened again after an earlier one of the same loop closed or failed. */
        final Counter reconnects;
        /** User requests the relay sent down the backend's tunnels: streams opened, retries included. */
        final Counter rqTotal;
        /** User requests the relay answered {@code 503} ({@code UH}) because the backend had no agent. */
        final Counter noAgent;
        /** Streams a request with a hash got on a tunnel of the ring member its hash fell to. */
        final Counter affinityHit;
        /** Streams a request with a hash got on another tunnel, its member having none with room. */
        final Counter affinityMiss;
        /** Upgrades the relay refused for its limits on a backend's or an agent's tunnels. */
        final Counter cxOverflow;
        /** When it was last handed out, for {@link StatsRegistry.Overflow#LRU}. */
        volatile long lastUsed = System.nanoTime();
        private final StatsRegistry registry;
        private final List<String> names = new ArrayList<>();

        private ReverseTunnelStats() {
            this.registry = StatsRegistry.NOOP;
            this.name = "-";
            this.cxTotal = registry.counter("none");
            this.reconnects = cxTotal;
            this.rqTotal = cxTotal;
            this.noAgent = cxTotal;
            this.affinityHit = cxTotal;
            this.affinityMiss = cxTotal;
            this.cxOverflow = cxTotal;
        }

        ReverseTunnelStats(StatsRegistry registry, String name, boolean relay, ReverseTunnels.Live live) {
            this.registry = registry;
            this.name = name;
            String p = "reverse_tunnel." + name + ".";
            gauge(p + "cx_active", "Reverse tunnels open", () -> live.tunnels(this));
            cxTotal = counter(p + "cx_total", "Reverse tunnels opened");
            Counter none = StatsRegistry.NOOP.counter("none");
            if (relay) {
                gauge(p + "rq_active", "Streams open on the backend's reverse tunnels", () -> live.streams(this));
                rqTotal = counter(p + "rq_total", "User requests sent down the backend's reverse tunnels (streams opened)");
                noAgent = counter(p + "no_agent", "User requests answered 503 because the backend had no agent connected");
                affinityHit = counter(p + "affinity_hit", "Streams of requests with a hash on the agent instance it fell to");
                affinityMiss = counter(p + "affinity_miss",
                        "Streams of requests with a hash on another agent, the instance it fell to having no room");
                cxOverflow = counter(p + "cx_overflow",
                        "Agent upgrades refused 503 for the relay's limits on the backend's or the agent's tunnels");
                reconnects = none;
            } else {
                reconnects = counter(p + "reconnects", "Reverse tunnels the agent opened again after one closed or failed");
                rqTotal = none;
                noAgent = none;
                affinityHit = none;
                affinityMiss = none;
                cxOverflow = none;
            }
        }

        private Counter counter(String name, String help) {
            names.add(name);
            return registry.counter(name, help);
        }

        private void gauge(String name, String help, java.util.function.LongSupplier value) {
            names.add(name);
            registry.gauge(name, help, value);
        }

        /** Forgets these stats (evicted under {@link StatsRegistry.Overflow#LRU}). */
        void unregister() {
            for (String n : names) registry.remove(n);
        }
    }

    /**
     * The {@link ReverseTunnelStats} of each backend, bounded as clusters are: at most {@link
     * StatsRegistry#maxClusters()} backends have stats of their own, and past that a new one counts
     * in {@code reverse_tunnel.other.*} or, with {@link StatsRegistry.Overflow#LRU}, takes the place
     * of the backend used least recently, whose stats are forgotten. Nothing is made until a relay
     * ({@link #relay}) or an agent ({@link #agent}) says which it is.
     */
    static final class ReverseTunnels {

        /** What the gauges read: the tunnels open, and their streams, of the backends a {@link ReverseTunnelStats} counts. */
        interface Live {
            /** {@return the tunnels open now of the backends counted in {@code stats}} */
            long tunnels(ReverseTunnelStats stats);

            /** {@return the streams reserved or open now on those tunnels} */
            long streams(ReverseTunnelStats stats);
        }

        private final StatsRegistry registry;
        private final Map<String, ReverseTunnelStats> backends = new ConcurrentHashMap<>();
        private final ReentrantLock lock = new ReentrantLock();
        private volatile ReverseTunnelStats other;
        private volatile Live live;
        private volatile boolean relay;

        ReverseTunnels(StatsRegistry registry) {
            this.registry = registry;
        }

        /** The proxy is a relay, whose tunnels {@code live} reads. */
        void relay(Live live) {
            this.relay = true;
            this.live = live;
        }

        /** The proxy is an agent, whose tunnels {@code live} reads. */
        void agent(Live live) {
            this.relay = false;
            this.live = live;
        }

        /**
         * The stats {@code backend} counts in, made the first time: its own, or {@code other} past
         * the limit; {@link ReverseTunnelStats#NOOP} without metrics, or before {@link #relay} or
         * {@link #agent}.
         */
        ReverseTunnelStats backend(String backend) {
            Live l = live;
            if (!registry.enabled() || l == null) return ReverseTunnelStats.NOOP;
            String name = org.microproxy.stats.TagExtractor.sanitize(backend);
            ReverseTunnelStats s = backends.get(name);
            if (s != null) {
                s.lastUsed = System.nanoTime();
                return s;
            }
            lock.lock();
            try {
                s = backends.get(name);
                if (s != null) return s;
                if (backends.size() >= registry.maxClusters()) {
                    if (registry.clusterOverflow() == StatsRegistry.Overflow.OTHER) return other(l);
                    evictLeastRecentlyUsed();
                }
                s = new ReverseTunnelStats(registry, name, relay, l);
                backends.put(name, s);
                return s;
            } finally {
                lock.unlock();
            }
        }

        /**
         * The stats {@code backend} counts in now, without making any: its own, {@code other} once
         * backends overflow into it, or null (none yet, or forgotten under LRU).
         */
        ReverseTunnelStats counted(String backend) {
            ReverseTunnelStats s = backends.get(org.microproxy.stats.TagExtractor.sanitize(backend));
            if (s != null) return s;
            return registry.clusterOverflow() == StatsRegistry.Overflow.OTHER ? other : null;
        }

        /** {@return the backends with stats of their own now, sorted (for tests)} */
        List<String> names() {
            List<String> all = new ArrayList<>(backends.keySet());
            all.sort(null);
            return all;
        }

        private ReverseTunnelStats other(Live l) {
            ReverseTunnelStats o = other;
            if (o == null) {
                o = new ReverseTunnelStats(registry, StatsRegistry.OTHER_CLUSTER, relay, l);
                other = o;
            }
            return o;
        }

        private void evictLeastRecentlyUsed() {
            ReverseTunnelStats oldest = null;
            for (ReverseTunnelStats s : backends.values()) {
                if (oldest == null || s.lastUsed - oldest.lastUsed < 0) oldest = s;
            }
            if (oldest != null && backends.remove(oldest.name, oldest)) oldest.unregister();
        }
    }

    /** {@code websocket.*}: WebSocket sessions, and the frames and messages of those the hooks watch. */
    static final class WebSocketStats {
        /** The close codes counted by name, 1000 to 1015; others are {@code other}. */
        private static final int FIRST_CODE = 1000;
        private static final int LAST_CODE = 1015;

        private final StatsRegistry registry;
        final Gauge sessionsActive;
        final Counter sessionsTotal;
        final Counter framesRx;
        final Counter framesTx;
        final Counter messagesRx;
        final Counter messagesTx;
        final Counter deflateBytesSaved;
        final Counter unjudged;
        private final AtomicReferenceArray<Counter> closeCodes = new AtomicReferenceArray<>(LAST_CODE - FIRST_CODE + 2);

        WebSocketStats(StatsRegistry registry) {
            this.registry = registry;
            sessionsActive = registry.gauge("websocket.sessions_active", "WebSocket sessions open");
            sessionsTotal = registry.counter("websocket.sessions_total", "WebSocket sessions opened");
            framesRx = registry.counter("websocket.frames_rx", "Frames read from either peer, of sessions whose frames are parsed");
            framesTx = registry.counter("websocket.frames_tx", "Frames written to either peer, of sessions whose frames are parsed");
            messagesRx = registry.counter("websocket.messages_rx", "Messages joined for the message hook");
            messagesTx = registry.counter("websocket.messages_tx", "Messages the message hook returned and the proxy sent");
            deflateBytesSaved = registry.counter("websocket.deflate_bytes_saved",
                    "Bytes permessage-deflate saved on the frames the proxy compressed");
            unjudged = registry.counter("websocket.unjudged",
                    "WebSocket connections ended or refused because their frames could not be shown to a hook that judges them");
        }

        /** {@code close_codes.<code>}: Close frames by status code; codes outside 1000 to 1015 are {@code other}. */
        Counter closeCode(int code) {
            int i = code >= FIRST_CODE && code <= LAST_CODE ? code - FIRST_CODE : LAST_CODE - FIRST_CODE + 1;
            Counter c = closeCodes.get(i);
            if (c == null) {
                String name = i <= LAST_CODE - FIRST_CODE ? Integer.toString(code) : "other";
                c = registry.counter("websocket.close_codes." + name, "Close frames, by status code");
                if (!closeCodes.compareAndSet(i, null, c)) c = closeCodes.get(i);
            }
            return c;
        }
    }

    // ---------------------------------------------------------------------------------------
    // quic.messages_rx, quic.messages_tx, quic.framing_errors
    // ---------------------------------------------------------------------------------------

    /**
     * {@code quic.*} of the streams of QUIC intercepted stream by stream whose hooks see whole
     * messages ({@code QuicInterceptor.streamMessage}, cut by a {@code MessageFramer}).
     */
    static final class QuicMessageStats {
        final Counter messagesRx;
        final Counter messagesTx;
        final Counter framingErrors;

        QuicMessageStats(StatsRegistry registry) {
            messagesRx = registry.counter("quic.messages_rx", "Whole messages cut from QUIC streams for the message hook");
            messagesTx = registry.counter("quic.messages_tx", "Messages the message hook returned and the proxy sent, framed");
            framingErrors = registry.counter("quic.framing_errors",
                    "QUIC streams reset because a peer sent a message over the limit, or bytes its framer cannot read");
        }
    }

    // ---------------------------------------------------------------------------------------
    // hooks.<family>.*
    // ---------------------------------------------------------------------------------------

    /**
     * {@code hooks.<family>.*}: one family of hooks' calls, errors, drops and rewrites, and how
     * long they took. The time is read only with metrics on: {@link #start} returns 0 otherwise,
     * and {@link #end} does nothing then.
     */
    static final class HookStats {
        /** Counts nothing: hooks run outside a proxy (in tests), or before their proxy's stats are known. */
        static final HookStats NOOP = new HookStats(StatsRegistry.NOOP, "none");

        final boolean enabled;
        final Counter invocations;
        final Counter errors;
        final Counter drops;
        final Counter rewrites;
        final Histogram latencyUs;

        HookStats(StatsRegistry registry, String family) {
            String p = "hooks." + family + ".";
            enabled = registry.enabled();
            invocations = registry.counter(p + "invocations", "Hook calls");
            errors = registry.counter(p + "errors", "Hook calls that failed: they threw, or returned what they may not");
            drops = registry.counter(p + "drops", "Hook calls that dropped what they were given");
            rewrites = registry.counter(p + "rewrites", "Hook calls that replaced what they were given, or answered for the server");
            latencyUs = registry.histogram(p + "latency_us", "Microseconds hook calls took", Histogram.microsecondBounds());
        }

        /** {@return when a call starts, for {@link #end}; 0 without metrics, when no clock is read} */
        long start() {
            return enabled ? System.nanoTime() : 0;
        }

        /** Counts a call that started at {@code start}. */
        void end(long start) {
            if (!enabled) return;
            invocations.inc();
            latencyUs.record((System.nanoTime() - start) / 1_000.0);
        }

        /** Counts a call that started at {@code start} and threw. */
        void failed(long start) {
            if (!enabled) return;
            end(start);
            errors.inc();
        }

        /** Counts what a call that was given {@code given} returned: null drops it, another object rewrites it. */
        void outcome(Object given, Object result) {
            if (result == null) {
                drops.inc();
            } else if (result != given) {
                rewrites.inc();
            }
        }

        /**
         * Counts what a frame interceptor made of {@code frame}: dropped (nothing in its place),
         * passed on (itself alone), or rewritten (anything else, frames it added included).
         */
        void frameOutcome(Object frame, Object result, boolean added) {
            if (result == null && !added) {
                drops.inc();
            } else if (result != frame || added) {
                rewrites.inc();
            }
        }
    }

    /** Every family of hooks. */
    static final class Hooks {
        final HookStats httpFilters;
        final HookStats frameInterceptor;
        final HookStats tcp;
        final HookStats udp;
        final HookStats quicStream;
        final HookStats quicDatagram;
        final HookStats quicMessage;
        final HookStats webSocketFrame;
        final HookStats webSocketMessage;

        Hooks(StatsRegistry registry) {
            httpFilters = new HookStats(registry, "http_filters");
            frameInterceptor = new HookStats(registry, "frame_interceptor");
            tcp = new HookStats(registry, "tcp");
            udp = new HookStats(registry, "udp");
            quicStream = new HookStats(registry, "quic_stream");
            quicDatagram = new HookStats(registry, "quic_datagram");
            quicMessage = new HookStats(registry, "quic_message");
            webSocketFrame = new HookStats(registry, "websocket_frame");
            webSocketMessage = new HookStats(registry, "websocket_message");
        }
    }

    // ---------------------------------------------------------------------------------------
    // request_decompressor.*
    // ---------------------------------------------------------------------------------------

    /** Request bodies with a {@code Content-Encoding}, for a proxy that decompresses them. */
    static final class RequestDecompressorStats {
        final Counter decompressed;
        final Counter notDecompressed;
        final Counter malformed;
        final Counter tooLarge;
        final Counter compressedBytes;
        final Counter uncompressedBytes;

        RequestDecompressorStats(StatsRegistry registry) {
            String prefix = "request_decompressor.";
            decompressed = registry.counter(prefix + "decompressed", "Request bodies decompressed, whole or in part");
            notDecompressed = registry.counter(prefix + "not_decompressed",
                    "Compressed request bodies left as they were (a coding not decompressed, no-transform, Content-Range)");
            malformed = registry.counter(prefix + "malformed", "Request bodies not valid for their Content-Encoding (400)");
            tooLarge = registry.counter(prefix + "too_large", "Request bodies over the size or ratio limit when decompressed (413)");
            compressedBytes = registry.counter(prefix + "total_compressed_bytes", "Bytes of request bodies before decompression");
            uncompressedBytes = registry.counter(prefix + "total_uncompressed_bytes", "Bytes of request bodies after decompression");
        }
    }

    // ---------------------------------------------------------------------------------------
    // auth.* and credential.<name>.*
    // ---------------------------------------------------------------------------------------

    /** {@code auth.*}: clients that did not authenticate, by what was wrong. */
    static final class AuthStats {
        final Counter failures;
        private final Counter missing;
        private final Counter rejected;
        private final Counter accessDenied;

        AuthStats(StatsRegistry registry) {
            failures = registry.counter("auth.failures", "Requests refused for want of valid proxy credentials, by any reason");
            missing = registry.counter("auth.failures.missing", "Requests that carried no credentials");
            rejected = registry.counter("auth.failures.rejected", "Requests whose credentials the authenticator refused");
            accessDenied = registry.counter("auth.failures.access_denied",
                    "Requests of an authenticated relay user that a backend's access rule refused");
        }

        /** Counts a failure: {@code missing} credentials, ones that were {@code rejected}, or a user the backend's rule refused ({@code access_denied}). */
        void failed(String reason) {
            failures.inc();
            switch (reason) {
                case "missing" -> missing.inc();
                case "access_denied" -> accessDenied.inc();
                default -> rejected.inc();
            }
        }
    }

    /**
     * {@code credential.<name>.*}: requests and bytes by the credential the client authenticated
     * with. Only the credentials the authenticator says it is configured with ({@link
     * org.microproxy.ProxyAuthenticator#credentials()}) get a series of their own, and at most the
     * registry's {@code maxClusters} of them; every other user name shares {@code credential.other.*}.
     * The number of series is therefore the number configured (bounded), whatever clients send.
     */
    static final class CredentialStats {

        /** The counters of one credential (or of {@code other}). */
        static final class Series {
            final Counter requests;
            final Counter denied;
            final Counter rxBytes;
            final Counter txBytes;

            Series(StatsRegistry registry, String name) {
                String prefix = "credential." + name + ".";
                requests = registry.counter(prefix + "rq_total", "Requests of the credential, whatever their outcome");
                denied = registry.counter(prefix + "rq_denied", "Requests of the credential that its binding refused");
                rxBytes = registry.counter(prefix + "rx_bytes", "Bytes the credential's clients sent to the proxy");
                txBytes = registry.counter(prefix + "tx_bytes", "Bytes the proxy sent to the credential's clients");
            }
        }

        static final String OTHER = StatsRegistry.OTHER_CLUSTER;

        private final StatsRegistry registry;
        private final Map<String, Series> series = new ConcurrentHashMap<>();
        /** The credential each series was made for: two names that sanitize alike never share one. */
        private final Map<String, String> owners = new ConcurrentHashMap<>();
        private final ReentrantLock lock = new ReentrantLock();
        private volatile Series other;

        CredentialStats(StatsRegistry registry) {
            this.registry = registry;
        }

        /** Makes the series of the configured credentials, and {@code other}'s, so that they read 0 before anything is counted. */
        void prime(java.util.Collection<String> credentials) {
            if (!registry.enabled()) return;
            other();
            for (String name : credentials) of(name, null);
        }

        private Series other() {
            Series o = other;
            if (o == null) {
                lock.lock();
                try {
                    o = other;
                    if (o == null) {
                        o = new Series(registry, OTHER);
                        other = o;
                    }
                } finally {
                    lock.unlock();
                }
            }
            return o;
        }

        /**
         * The series of {@code credential}: its own when {@code configured} has it (or, with {@code
         * configured} null, always) and the limit allows, else {@code other}'s. A null name, a name
         * that is not configured and a name that sanitizes like another's are {@code other}'s.
         */
        Series of(String credential, Map<String, ?> configured) {
            if (credential == null || (configured != null && !configured.containsKey(credential))) return other();
            String name = org.microproxy.stats.TagExtractor.sanitize(credential);
            if (name.equals(OTHER)) return other();
            Series s = series.get(name);
            if (s != null) return credential.equals(owners.get(name)) ? s : other();
            lock.lock();
            try {
                s = series.get(name);
                if (s != null) return credential.equals(owners.get(name)) ? s : other();
                if (series.size() >= registry.maxClusters()) return other();
                s = new Series(registry, name);
                owners.put(name, credential);
                series.put(name, s);
                return s;
            } finally {
                lock.unlock();
            }
        }

        /** {@return the names of the series that exist, {@code other} included once it does (for tests)} */
        java.util.SortedSet<String> names() {
            java.util.SortedSet<String> all = new java.util.TreeSet<>(series.keySet());
            if (other != null) all.add(OTHER);
            return all;
        }
    }
}

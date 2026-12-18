/*
 * Ported from quinn-proto src/connection/mod.rs (on_ack_received, detect_spurious_loss,
 * drain_lost_packets, process_ecn, on_packet_acked, on_loss_detection_timeout,
 * detect_lost_packets, loss_time_and_space, pto_time_and_space,
 * peer_completed_address_validation, set_loss_detection_timer, pto, discard_space,
 * reset_idle_timeout) and src/connection/paths.rs (PathData, InFlight) (Apache-2.0).
 */
package io.github.mahmoudimus.quic.connection;

import io.github.mahmoudimus.quic.QuicException;
import io.github.mahmoudimus.quic.congestion.Controller;
import io.github.mahmoudimus.quic.congestion.RateSample;
import io.github.mahmoudimus.quic.congestion.RttEstimator;
import io.github.mahmoudimus.quic.frame.Frame;
import io.github.mahmoudimus.quic.params.TransportParameters;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.random.RandomGenerator;

/**
 * Loss detection and congestion control of one connection (RFC 9002): the three packet number
 * spaces, the in-flight counts, the RTT estimator, the congestion controller, the pacer, MTU
 * discovery and the probe timeout. It sets {@link Timer#LOSS_DETECTION} in the connection's {@link
 * TimerTable}; the connection calls {@link #onLossDetectionTimeout} when it fires.
 *
 * <p>The connection layer reports what it sends ({@link #onPacketSent}, {@link #onDatagramSent})
 * and receives ({@link #onPacketReceived}, {@link #onAckReceived}); acknowledged and lost packets
 * are handed to a {@link Listener}, and the control frames of lost packets are queued again in their
 * space's {@link PacketSpace#pending()}.
 *
 * <p>Persistent congestion (RFC 9002 section 7.6) is detected among packets deemed lost on receipt
 * of an ACK: two ack-eliciting packets lost more than {@code persistentCongestionThreshold} PTOs
 * apart, with nothing acknowledged between them, both sent after the first RTT sample.
 *
 * <p>Times and durations are nanoseconds.
 *
 * <p><b>Threads.</b> Not thread-safe and takes no locks; owned by one connection, which serializes
 * access.
 */
public final class Recovery {

    /** The largest PTO backoff exponent. */
    static final int MAX_BACKOFF_EXPONENT = 16;

    /** Receives acknowledged and lost packets. */
    public interface Listener {

        /** A listener that does nothing. */
        Listener NONE = new Listener() {};

        /**
         * A packet was acknowledged. Its in-flight accounting is already done.
         *
         * @param space the packet's space
         * @param packetNumber the packet number
         * @param packet the packet
         */
        default void onPacketAcked(SpaceId space, long packetNumber, SentPacket packet) {}

        /**
         * A packet was deemed lost. Its control frames are already queued again in its space; its
         * STREAM frames are the listener's to retransmit.
         *
         * @param space the packet's space
         * @param packetNumber the packet number
         * @param packet the packet
         */
        default void onPacketLost(SpaceId space, long packetNumber, SentPacket packet) {}

        /**
         * The listener of a connection's streams, as quinn wires it: acknowledged STREAM frames and
         * RESET_STREAMs release stream state, lost STREAM frames are queued again.
         *
         * @param streams the streams
         * @return the listener
         */
        static Listener forStreams(StreamsState streams) {
            return new Listener() {
                @Override
                public void onPacketAcked(SpaceId space, long packetNumber, SentPacket packet) {
                    if (packet.retransmits() != null) {
                        for (Retransmits.PendingReset r : packet.retransmits().resetStream) {
                            streams.resetAcked(r.id(), r.reliableSize());
                        }
                    }
                    for (StreamMeta frame : packet.streamFrames()) {
                        streams.receivedAckOf(frame);
                    }
                }

                @Override
                public void onPacketLost(SpaceId space, long packetNumber, SentPacket packet) {
                    for (StreamMeta frame : packet.streamFrames()) {
                        streams.retransmit(frame);
                    }
                }
            };
        }
    }

    private record Deadline(long time, SpaceId space) {}

    private final Side side;
    private final RecoveryConfig config;
    private final TimerTable timers;
    private final RandomGenerator random;
    private final PacketSpace[] spaces = new PacketSpace[3];
    private final AckFrequencyState ackFrequency;
    PacketNumberFilter packetNumberFilter;
    /** The path packets are sent on. */
    private PathData path;
    /** The path before the last migration, whose packets may still be in flight; null if none. */
    private PathData prevPath;

    private int ptoCount;
    /** Probe timeouts so far, which {@link #ptoCount} forgets on every acknowledgment. */
    private long probeTimeoutCount;
    /** Bytes of datagrams sent and received on every path, which each path's counts start over for. */
    private long sentBytesTotal;
    private long receivedBytesTotal;
    private boolean appLimited;
    private boolean handshakeConfirmed;
    private boolean closed;
    private boolean sendingEcn = true;
    private long peerAckDelayExponent = TransportParameters.DEFAULT_ACK_DELAY_EXPONENT;
    /** When the running {@link Timer#KEY_DISCARD} started, and the space whose PTO times it. */
    private long keyDiscardStart;
    private SpaceId keyDiscardSpace = SpaceId.DATA;

    private long sentPacketCount;
    private long lostPacketCount;
    private long lostByteCount;
    private long congestionEventCount;
    private long spuriousCongestionEventCount;
    private long lostMtuProbeCount;
    private long blackHoleCount;

    /**
     * Loss recovery for a new connection.
     *
     * @param side this endpoint's role; a client's address is always validated, a server's peer
     *     address is not until {@link #setAddressValidated()}
     * @param config the configuration
     * @param timers the connection's timers, where {@link Timer#LOSS_DETECTION} and {@link
     *     Timer#MAX_ACK_DELAY} are set
     * @param random the source of randomness for skipped packet numbers
     * @param now the current time
     */
    public Recovery(Side side, RecoveryConfig config, TimerTable timers, RandomGenerator random, long now) {
        this(side, config, timers, random, now, null, null);
    }

    /**
     * Loss recovery for a new connection on a path between two addresses.
     *
     * @param remote the peer's address, or null
     * @param local the local address, or null for the endpoint's default
     * @see #Recovery(Side, RecoveryConfig, TimerTable, RandomGenerator, long)
     */
    Recovery(Side side, RecoveryConfig config, TimerTable timers, RandomGenerator random, long now,
            InetSocketAddress remote, InetSocketAddress local) {
        this.side = side;
        this.config = config;
        this.timers = timers;
        this.random = random;
        for (SpaceId id : SpaceId.values()) {
            spaces[id.ordinal()] = new PacketSpace(id, now);
        }
        this.path = PathData.create(config, remote, local, -1, 0, now);
        path.validated = side.isClient();
        this.ackFrequency = new AckFrequencyState(config.maxAckDelay());
        this.packetNumberFilter = new PacketNumberFilter(random);
    }

    // ---------------------------------------------------------------------------------------
    // Accessors and inputs

    /**
     * A packet number space.
     *
     * @param id which space
     * @return the space
     */
    public PacketSpace space(SpaceId id) {
        return spaces[id.ordinal()];
    }

    /**
     * The path packets are sent on.
     *
     * @return the current path
     */
    public PathData path() {
        return path;
    }

    /**
     * The path before the last migration, kept for the packets still in flight on it.
     *
     * @return the previous path, or null
     */
    public PathData prevPath() {
        return prevPath;
    }

    /**
     * Switches to another path; packets in flight on the one it replaces stay counted there.
     *
     * @param next the new current path
     * @param keepPrevious whether the replaced path becomes the previous path; else the previous
     *     path stays as it was
     * @return the replaced path
     */
    PathData setPath(PathData next, boolean keepPrevious) {
        PathData old = path;
        path = next;
        if (keepPrevious) {
            prevPath = old;
        }
        return old;
    }

    /**
     * Forgets the previous path, or sets it.
     *
     * @param prev the previous path, or null
     */
    void setPrevPath(PathData prev) {
        prevPath = prev;
    }

    /**
     * The RTT estimator.
     *
     * @return the estimator
     */
    public RttEstimator rtt() {
        return path.rtt;
    }

    /**
     * The congestion controller.
     *
     * @return the controller
     */
    public Controller congestion() {
        return path.congestion;
    }

    /**
     * MTU discovery.
     *
     * @return the discovery state
     */
    public MtuDiscovery mtud() {
        return path.mtud;
    }

    /**
     * The ACK delays of both endpoints.
     *
     * @return the ACK frequency state
     */
    public AckFrequencyState ackFrequency() {
        return ackFrequency;
    }

    /**
     * Bytes in flight.
     *
     * @return the size of congestion-controlled packets neither acknowledged nor lost
     */
    public long bytesInFlight() {
        return path.inFlightBytes;
    }

    /**
     * Ack-eliciting packets in flight.
     *
     * @return the count
     */
    public long ackElicitingInFlight() {
        return path.inFlightAckEliciting;
    }

    /**
     * The number of probe timeouts since the last acknowledgement, which sets the backoff.
     *
     * @return the PTO count
     */
    public int ptoCount() {
        return ptoCount;
    }

    /**
     * Whether a packet of some size fits the congestion window.
     *
     * @param bytes the packet's size
     * @return true if sending it would exceed the window
     */
    public boolean isCongestionBlocked(long bytes) {
        return path.inFlightBytes + bytes > path.congestion.window();
    }

    /**
     * Records whether the application, not the congestion window, limited the last send; ACKs then
     * do not grow the window.
     *
     * @param appLimited whether sending was application limited
     */
    public void setAppLimited(boolean appLimited) {
        this.appLimited = appLimited;
        if (appLimited) {
            path.deliveryRate.onAppLimited(path.inFlightBytes);
        }
    }

    /**
     * The delivery rate sampler of the connection's congestion-controlled packets.
     *
     * @return the sampler
     */
    public DeliveryRate deliveryRate() {
        return path.deliveryRate;
    }

    /**
     * Whether the application, not the congestion window or the pacer, limited the last send.
     *
     * @return the flag ACKs are processed with
     */
    public boolean isAppLimited() {
        return appLimited;
    }

    /**
     * Records that the handshake is confirmed (RFC 9001 section 4.1.2); until then the probe
     * timeout ignores the application data space (RFC 9002 section 6.2.1).
     *
     * @param confirmed whether it is confirmed
     */
    public void setHandshakeConfirmed(boolean confirmed) {
        this.handshakeConfirmed = confirmed;
    }

    /** Stops loss detection for good, as the connection closes. */
    public void close() {
        closed = true;
        timers.stop(Timer.LOSS_DETECTION);
    }

    /**
     * Whether ECN-marked packets are being sent; an ACK without ECN counts or with invalid ones
     * turns it off.
     *
     * @return true while ECN is in use
     */
    public boolean sendingEcn() {
        return sendingEcn;
    }

    /**
     * Sets whether ECN is in use, for a connection that cannot mark packets.
     *
     * @param sendingEcn whether outgoing packets carry ECT(0)
     */
    public void setSendingEcn(boolean sendingEcn) {
        this.sendingEcn = sendingEcn;
    }

    /**
     * Applies the peer's transport parameters: its {@code ack_delay_exponent}, {@code max_ack_delay}
     * and {@code max_udp_payload_size}.
     *
     * @param params the peer's parameters
     */
    public void setPeerParams(TransportParameters params) {
        peerAckDelayExponent = params.ackDelayExponent();
        ackFrequency.setPeerMaxAckDelay(params.maxAckDelay() * 1_000_000L);
        path.mtud.onPeerMaxUdpPayloadSizeReceived((int) Math.min(params.maxUdpPayloadSize(), MtuDiscoveryConfig.MAX_UDP_PAYLOAD));
    }

    /** Records that the peer's address is validated, lifting the anti-amplification limit. */
    public void setAddressValidated() {
        path.validated = true;
    }

    /**
     * Whether a server must not send yet: until the peer's address is validated it may send at most
     * three times what it received (RFC 9000 section 8.1).
     *
     * @param bytesToSend the bytes about to be sent
     * @return true if they would exceed the limit
     */
    public boolean antiAmplificationBlocked(long bytesToSend) {
        return !path.validated && path.totalReceived * 3 < path.totalSent + bytesToSend;
    }

    /**
     * How many more bytes the anti-amplification limit lets this endpoint send.
     *
     * @return three times the bytes received less those sent, at least 0; {@link Long#MAX_VALUE}
     *     once the peer's address is validated
     */
    public long antiAmplificationBudget() {
        return path.validated ? Long.MAX_VALUE : Math.max(0, path.totalReceived * 3 - path.totalSent);
    }

    // ---------------------------------------------------------------------------------------
    // Sending

    /**
     * Allocates the next packet number of a space; the application data space occasionally skips
     * one (see {@link PacketNumberFilter}).
     *
     * @param id the space
     * @return the packet number
     */
    public long nextPacketNumber(SpaceId id) {
        PacketSpace space = space(id);
        return id == SpaceId.DATA ? packetNumberFilter.allocate(random, space) : space.getTxNumber();
    }

    /**
     * The packet number {@link #nextPacketNumber} would allocate.
     *
     * @param id the space
     * @return the packet number
     */
    public long peekPacketNumber(SpaceId id) {
        PacketSpace space = space(id);
        return id == SpaceId.DATA ? packetNumberFilter.peek(space) : space.nextPacketNumber();
    }

    /**
     * Records a sent packet: in-flight counts, the time of the last ack-eliciting packet, pacing,
     * and the loss detection timer.
     *
     * @param now the current time
     * @param id the packet's space
     * @param packetNumber its number
     * @param packet what to remember about it
     */
    public void onPacketSent(long now, SpaceId id, long packetNumber, SentPacket packet) {
        PacketSpace space = space(id);
        if (packet.size() != 0) {
            path.deliveryRate.onPacketSent(now, packet, path.inFlightBytes);
        }
        packet.setEcnMarked(sendingEcn);
        addInFlight(packet);
        SentPacket forgotten = space.sent(packetNumber, packet);
        if (forgotten != null) {
            removeInFlight(forgotten);
        }
        sentPacketCount++;
        if (packet.size() != 0) {
            if (packet.ackEliciting()) {
                space.timeOfLastAckElicitingPacket = now;
            }
            setLossDetectionTimer(now);
            path.pacer.onTransmit(packet.size());
        }
    }

    /**
     * Records a sent datagram, for the congestion controller and the anti-amplification limit.
     *
     * @param now the current time
     * @param bytes the datagram's size
     * @param lastPacketNumber the number of the last packet in it
     */
    public void onDatagramSent(long now, long bytes, long lastPacketNumber) {
        path.totalSent += bytes;
        sentBytesTotal += bytes;
        path.congestion.onSent(now, bytes, lastPacketNumber);
    }

    /**
     * Records a received datagram, for the anti-amplification limit.
     *
     * @param bytes the datagram's size
     */
    public void onDatagramReceived(long bytes) {
        path.totalReceived += bytes;
        receivedBytesTotal += bytes;
    }

    /**
     * Records a datagram of path validation frames sent outside the current path's accounting (to
     * the previous path, a probed one, or another the peer challenged from), for {@link #sentBytes}.
     *
     * @param bytes the datagram's size
     */
    void onPathDatagramSent(long bytes) {
        sentBytesTotal += bytes;
    }

    /**
     * Records a datagram received from an address other than the current path's (a probed path, or
     * a peer probing a new one), for {@link #receivedBytes}.
     *
     * @param bytes the datagram's size
     */
    void onOffPathDatagramReceived(long bytes) {
        receivedBytesTotal += bytes;
    }

    /**
     * When pacing allows a packet; sets or stops {@link Timer#PACING}.
     *
     * @param now the current time
     * @param bytesToSend the packet's size
     * @return the time to try again, or {@link NanoClock#NONE} to send now
     */
    public long pacingDelay(long now, long bytesToSend) {
        long window = path.congestion.window();
        long rate = path.congestion.pacingRate();
        if (rate > 0) {
            // The pacer refills 1.25 windows per RTT: a smaller window paces at the controller's rate
            window = Pacer.rateLimitedWindow(path.rtt.get(), window, rate);
        }
        long t = path.pacer.delay(path.rtt.get(), bytesToSend, path.mtud.currentMtu(), window, now);
        if (t == NanoClock.NONE) {
            timers.stop(Timer.PACING);
        } else {
            timers.set(Timer.PACING, t);
        }
        return t;
    }

    // ---------------------------------------------------------------------------------------
    // Receiving

    /**
     * Records an authenticated packet: duplicate detection, ACK bookkeeping, and the {@link
     * Timer#MAX_ACK_DELAY} timer in the application data space.
     *
     * @param now the current time
     * @param id the packet's space
     * @param packetNumber its number
     * @param ackEliciting whether it is ack-eliciting
     * @return true if it is a duplicate, to be dropped
     */
    public boolean onPacketReceived(long now, SpaceId id, long packetNumber, boolean ackEliciting) {
        PacketSpace space = space(id);
        if (space.onPacketReceived(now, packetNumber, ackEliciting)) {
            return true;
        }
        if (id == SpaceId.DATA) {
            long deadline = space.pendingAcks.maxAckDelayTimeout(ackFrequency.maxAckDelay());
            if (deadline != NanoClock.NONE) {
                timers.set(Timer.MAX_ACK_DELAY, deadline);
            }
        }
        return false;
    }

    /**
     * Records that an ACK frame was sent in a space.
     *
     * @param id the space
     */
    public void onAcksSent(SpaceId id) {
        space(id).pendingAcks.acksSent();
        if (id == SpaceId.DATA) {
            timers.stop(Timer.MAX_ACK_DELAY);
        }
    }

    /** Handles the expiry of {@link Timer#MAX_ACK_DELAY}: an ACK is now due. */
    public void onMaxAckDelayTimeout() {
        space(SpaceId.DATA).pendingAcks.onMaxAckDelayTimeout();
    }

    /**
     * Processes an ACK frame (RFC 9002 section 6 and appendix A.7): acknowledges packets, takes an
     * RTT sample, detects loss, validates ECN counts and rearms the loss detection timer.
     *
     * @param now the current time
     * @param id the space the ACK arrived in
     * @param ack the frame
     * @param listener receives the acknowledged and lost packets
     * @throws QuicException {@code PROTOCOL_VIOLATION} if the ACK covers a packet number never sent
     */
    public void onAckReceived(long now, SpaceId id, Frame.Ack ack, Listener listener) throws QuicException {
        PacketSpace space = space(id);
        if (ack.largest() >= space.nextPacketNumber) {
            throw new QuicException(QuicException.PROTOCOL_VIOLATION, "unsent packet acked");
        }
        boolean newLargest = false;
        if (space.largestAckedPacket < 0 || ack.largest() > space.largestAckedPacket) {
            space.largestAckedPacket = ack.largest();
            SentPacket info = space.sentPackets.get(ack.largest());
            if (info != null) {
                // A misbehaving peer may ack a packet never sent; at worst the window shrinks
                space.largestAckedPacketSent = info.timeSent();
            }
            newLargest = true;
        }
        if (detectSpuriousLoss(ack, space)) {
            spuriousCongestionEventCount++;
            path.congestion.onSpuriousCongestionEvent();
        }
        // Look only at packets actually tracked, so huge ranges cost nothing
        RangeSet newlyAcked = new RangeSet();
        for (Frame.AckRange range : ack.ranges()) {
            packetNumberFilter.checkAck(id, range.smallest(), range.largest());
            for (Long pn : space.sentPackets.range(range.smallest(), range.largest() + 1).keySet()) {
                newlyAcked.insertOne(pn);
            }
        }
        if (newlyAcked.isEmpty()) {
            return;
        }
        boolean ackElicitingAcked = false;
        long newlyAckedPathEcn = 0;
        long newlyAckedOtherPathEcn = 0;
        for (long pn : newlyAcked.elements().toArray()) {
            SentPacket info = space.take(pn);
            if (info == null) {
                continue;
            }
            if (info.ecnMarked()) {
                if (info.pathGeneration() == path.generation()) {
                    newlyAckedPathEcn++;
                } else {
                    newlyAckedOtherPathEcn++;
                }
            }
            if (info.largestAcked() >= 0) {
                // The peer has our ACK of everything up to here; stop acknowledging those packets
                // (RFC 9000 section 13.2.4)
                space.pendingAcks.subtractBelow(info.largestAcked());
            }
            ackElicitingAcked |= info.ackEliciting();
            // An MTU probe raises the MTU when acknowledged
            if (path.mtud.onAcked(id, pn, info.size())) {
                path.congestion.onMtuUpdate(path.mtud.currentMtu());
            }
            if (id == SpaceId.DATA) {
                ackFrequency.onAcked(pn);
            }
            onPacketAcked(now, id, pn, info, listener);
        }
        RateSample rateSample = path.deliveryRate.sample(path.rtt.hasSample() ? path.rtt.min() : 0);
        if (rateSample != null) {
            path.congestion.onRateSample(now, rateSample);
        }
        path.congestion.onEndAcks(now, path.inFlightBytes, appLimited, space.largestAckedPacket);

        if (newLargest && ackElicitingAcked) {
            long ackDelay = 0;
            if (id == SpaceId.DATA) {
                long micros = ack.ackDelay() > (Long.MAX_VALUE >>> peerAckDelayExponent)
                        ? Long.MAX_VALUE
                        : ack.ackDelay() << peerAckDelayExponent;
                ackDelay = Math.min(ackFrequency.peerMaxAckDelay(), saturatingMul(micros, 1_000));
            }
            long sample = Math.max(0, now - space.largestAckedPacketSent);
            path.rtt.update(ackDelay, sample);
            if (path.firstAfterRttSampleSpace == null) {
                path.firstAfterRttSampleSpace = id;
                path.firstAfterRttSamplePacket = space.nextPacketNumber;
            }
        }
        // The PTO may have changed, with the RTT estimate or the peer's max_ack_delay
        updateKeyDiscardTimer();

        detectLostPackets(now, id, true, listener);

        if (peerCompletedAddressValidation()) {
            ptoCount = 0;
        }

        if (sendingEcn && newlyAckedPathEcn > 0) {
            if (ack.ecn() != null) {
                // Only in-order ACKs give a well-defined increase to compare with; when an ACK
                // spans ECN-marked packets from both an older path and the current path, advance
                // the baseline so old-path bleaching/corruption/CE does not misclassify the new path.
                if (newLargest) {
                    if (newlyAckedOtherPathEcn == 0) {
                        processEcn(now, space, newlyAckedPathEcn, ack.ecn(), space.largestAckedPacketSent);
                    } else {
                        advanceEcnBaseline(space, ack.ecn());
                    }
                }
            } else {
                disableEcn(); // ECN-marked packet acknowledged without ECN counts
            }
        } else if (ack.ecn() != null && newLargest) {
            advanceEcnBaseline(space, ack.ecn());
        }
        setLossDetectionTimer(now);
    }

    /** True if the ACK acknowledged every packet deemed lost: the last congestion event was spurious. */
    private static boolean detectSpuriousLoss(Frame.Ack ack, PacketSpace space) {
        if (space.lostPackets.isEmpty()) {
            return false;
        }
        for (Frame.AckRange range : ack.ranges()) {
            space.lostPackets.subMap(range.smallest(), true, range.largest(), true).clear();
        }
        return space.lostPackets.isEmpty();
    }

    /** Forgets lost packets sent more than two PTOs ago, which will not be acknowledged. */
    private void drainLostPackets(long now, PacketSpace space) {
        long twoPto = 2 * path.rtt.ptoBase();
        space.lostPackets.values().removeIf(timeSent -> Math.max(0, now - timeSent) > twoPto);
    }

    private void disableEcn() {
        sendingEcn = false;
        path.ecnFailed = true;
    }

    private static void advanceEcnBaseline(PacketSpace space, Frame.EcnCounts ecn) {
        if (ecn.ect0() >= space.ecnFeedback.ect0()
                && ecn.ect1() >= space.ecnFeedback.ect1()
                && ecn.ce() >= space.ecnFeedback.ce()) {
            space.ecnFeedback = ecn;
        }
    }

    private void processEcn(long now, PacketSpace space, long newlyAcked, Frame.EcnCounts ecn, long largestSentTime) {
        boolean ce;
        try {
            ce = space.detectEcn(newlyAcked, ecn);
        } catch (IllegalArgumentException e) {
            // Halt ECN on this path; keep monotonic peer counts as baseline for future paths, or
            // zero them if the peer regressed.
            disableEcn();
            if (ecn.ect0() >= space.ecnFeedback.ect0()
                    && ecn.ect1() >= space.ecnFeedback.ect1()
                    && ecn.ce() >= space.ecnFeedback.ce()) {
                space.ecnFeedback = ecn;
            } else {
                space.ecnFeedback = new Frame.EcnCounts(0, 0, 0);
            }
            return;
        }
        path.ecnValidated = true;
        if (ce) {
            congestionEventCount++;
            path.congestion.onCongestionEvent(now, largestSentTime, false, true, 0);
        }
    }

    private void onPacketAcked(long now, SpaceId id, long pn, SentPacket info, Listener listener) {
        removeInFlight(info);
        if (info.size() != 0) {
            path.deliveryRate.onPacketAcked(now, info);
        }
        if (info.ackEliciting() && !path.hasChallenge) {
            // Only while the current path is not being validated, so that ACKs of packets sent on
            // an older path do not grow the window of a path that may be an attacker's
            path.congestion.onAck(now, info.timeSent(), info.size(), appLimited, path.rtt);
        }
        listener.onPacketAcked(id, pn, info);
    }

    // ---------------------------------------------------------------------------------------
    // Loss detection

    /**
     * Handles the expiry of {@link Timer#LOSS_DETECTION}: time-threshold loss detection if a loss
     * time is set, otherwise a probe timeout, which asks for one or two probe packets (see {@link
     * PacketSpace#lossProbes()}) and doubles the next timeout.
     *
     * @param now the current time
     * @param listener receives lost packets
     */
    public void onLossDetectionTimeout(long now, Listener listener) {
        Deadline loss = lossTimeAndSpace();
        if (loss != null) {
            detectLostPackets(now, loss.space(), false, listener);
            setLossDetectionTimer(now);
            return;
        }
        Deadline pto = ptoTimeAndSpace(now);
        if (pto == null) {
            return;
        }
        // Without ack-eliciting packets in flight this is the client's anti-deadlock probe
        int count = path.inFlightAckEliciting == 0 ? 1 : 2;
        PacketSpace space = space(pto.space());
        space.lossProbes = (int) Math.min((long) space.lossProbes + count, Integer.MAX_VALUE);
        ptoCount = ptoCount == Integer.MAX_VALUE ? ptoCount : ptoCount + 1;
        probeTimeoutCount++;
        // RFC 9000 section 13.4.2.2 / RFC 9002 section 7.1: if ECN-marked packets are dropped by
        // an on-path blackhole, stop marking ECN on PTO retries so probes traverse as Not-ECT.
        if (sendingEcn && ptoCount >= (path.ecnValidated ? 3 : 2)) {
            disableEcn();
        }
        setLossDetectionTimer(now);
    }

    /**
     * Detects lost packets in a space (RFC 9002 section 6.1, appendix A.10): packets sent before
     * the largest acknowledged that are {@code packetThreshold} packets older, or older than {@code
     * timeThreshold} RTTs.
     */
    private void detectLostPackets(long now, SpaceId id, boolean dueToAck, Listener listener) {
        PacketSpace space = space(id);
        List<Long> lost = new ArrayList<>();
        long lostMtuProbe = -1;
        long inFlightMtuProbe = id == SpaceId.DATA ? path.mtud.inFlightMtuProbe() : -1;
        long lossDelay = Math.max((long) (path.rtt.conservative() * config.timeThreshold()), RttEstimator.TIMER_GRANULARITY);
        long largestAcked = space.largestAckedPacket;
        long packetThreshold = config.packetThreshold();
        long lostBytes = 0;
        // The PTO always includes max_ack_delay here, as in the application data space (RFC 9001
        // section 7.6.1)
        long congestionPeriod = saturatingMul(pto(SpaceId.DATA), config.persistentCongestionThreshold());
        long persistentCongestionStart = NanoClock.NONE;
        long prevPacket = -1;
        boolean inPersistentCongestion = false;
        space.lossTime = NanoClock.NONE;

        for (Map.Entry<Long, SentPacket> e : space.sentPackets.range(0, largestAcked).entrySet()) {
            long packet = e.getKey();
            SentPacket info = e.getValue();
            if (prevPacket < 0 || prevPacket != packet - 1) {
                persistentCongestionStart = NanoClock.NONE; // a packet in between was acknowledged
            }
            boolean tooOld = Math.max(0, now - info.timeSent()) >= lossDelay;
            if (tooOld || largestAcked >= packet + packetThreshold) {
                if (packet == inFlightMtuProbe) {
                    lostMtuProbe = packet; // not a congestion signal
                } else {
                    lost.add(packet);
                    lostBytes += info.size();
                    if (info.ackEliciting() && dueToAck) {
                        if (persistentCongestionStart != NanoClock.NONE) {
                            if (info.timeSent() - persistentCongestionStart > congestionPeriod) {
                                inPersistentCongestion = true;
                            }
                        } else if (sentAfterFirstRttSample(id, packet)) {
                            persistentCongestionStart = info.timeSent();
                        }
                    }
                }
            } else {
                long nextLossTime = info.timeSent() + lossDelay;
                space.lossTime = space.lossTime == NanoClock.NONE ? nextLossTime : Math.min(space.lossTime, nextLossTime);
                persistentCongestionStart = NanoClock.NONE;
            }
            prevPacket = packet;
        }

        drainLostPackets(now, space);

        if (!lost.isEmpty()) {
            long oldBytesInFlight = path.inFlightBytes;
            long largestLostSent = space.sentPackets.get(lost.get(lost.size() - 1)).timeSent();
            lostPacketCount += lost.size();
            lostByteCount += lostBytes;
            for (long pn : lost) {
                SentPacket info = space.take(pn);
                removeInFlight(info);
                if (info.retransmits() != null) {
                    space.pending.merge(info.retransmits());
                }
                listener.onPacketLost(id, pn, info);
                if (id == SpaceId.DATA) {
                    path.mtud.onNonProbeLost(pn, info.size());
                }
                space.lostPackets.put(pn, info.timeSent());
            }
            if (path.mtud.blackHoleDetected(now)) {
                blackHoleCount++;
                path.congestion.onMtuUpdate(path.mtud.currentMtu());
            }
            // Lost ACK-only packets carry no congestion penalty
            if (oldBytesInFlight != path.inFlightBytes) {
                congestionEventCount++;
                path.congestion.onCongestionEvent(now, largestLostSent, inPersistentCongestion, false, lostBytes);
            }
        }
        if (lostMtuProbe >= 0) {
            SentPacket info = space.take(lostMtuProbe);
            removeInFlight(info);
            path.mtud.onProbeLost();
            lostMtuProbeCount++;
        }
    }

    /** Whether a packet was sent after the first RTT sample was taken. */
    private boolean sentAfterFirstRttSample(SpaceId id, long packet) {
        if (path.firstAfterRttSampleSpace == null) {
            return false;
        }
        int c = Integer.compare(path.firstAfterRttSampleSpace.ordinal(), id.ordinal());
        return c < 0 || (c == 0 && path.firstAfterRttSamplePacket < packet);
    }

    private Deadline lossTimeAndSpace() {
        Deadline best = null;
        for (PacketSpace s : spaces) {
            if (s.lossTime != NanoClock.NONE && (best == null || s.lossTime < best.time())) {
                best = new Deadline(s.lossTime, s.id());
            }
        }
        return best;
    }

    /** The earliest probe timeout and its space (RFC 9002 appendix A.8). */
    private Deadline ptoTimeAndSpace(long now) {
        long backoff = 1L << Math.min(ptoCount, MAX_BACKOFF_EXPONENT);
        long duration = saturatingMul(path.rtt.ptoBase(), backoff);
        if (path.inFlightAckEliciting == 0) {
            // The client's anti-deadlock probe (RFC 9002 section 6.2.2.1): Handshake if it has the
            // keys, else Initial
            SpaceId id = space(SpaceId.HANDSHAKE).keys != null ? SpaceId.HANDSHAKE : SpaceId.INITIAL;
            return new Deadline(now + duration, id);
        }
        Deadline result = null;
        for (PacketSpace s : spaces) {
            if (!s.hasInFlight()) {
                continue;
            }
            if (s.id() == SpaceId.DATA) {
                if (!handshakeConfirmed) {
                    return result; // skip application data until the handshake is confirmed
                }
                duration = saturatingAdd(duration, saturatingMul(ackFrequency.maxAckDelayForPto(), backoff));
            }
            if (s.timeOfLastAckElicitingPacket == NanoClock.NONE) {
                continue;
            }
            long pto = saturatingAdd(s.timeOfLastAckElicitingPacket, duration);
            if (result == null || pto < result.time()) {
                result = new Deadline(pto, s.id());
            }
        }
        return result;
    }

    /**
     * Whether the peer must have validated this endpoint's address: always for a server; for a
     * client once a Handshake or 1-RTT packet is acknowledged, or the handshake keys are discarded
     * while 1-RTT keys are installed.
     *
     * @return true if the peer completed address validation
     */
    public boolean peerCompletedAddressValidation() {
        if (side.isServer() || closed) {
            return true;
        }
        return space(SpaceId.HANDSHAKE).largestAckedPacket >= 0 || space(SpaceId.DATA).largestAckedPacket >= 0
                || (space(SpaceId.DATA).keys != null && space(SpaceId.HANDSHAKE).keys == null);
    }

    /**
     * Arms or stops {@link Timer#LOSS_DETECTION} (RFC 9002 appendix A.8).
     *
     * @param now the current time
     */
    public void setLossDetectionTimer(long now) {
        if (closed) {
            return; // never rearm on a closed connection
        }
        Deadline loss = lossTimeAndSpace();
        if (loss != null) {
            timers.set(Timer.LOSS_DETECTION, loss.time()); // time-threshold loss detection
            return;
        }
        if (antiAmplificationBlocked(1)) {
            timers.stop(Timer.LOSS_DETECTION); // nothing could be sent anyway
            return;
        }
        if (path.inFlightAckEliciting == 0 && peerCompletedAddressValidation()) {
            // Nothing to detect, and no anti-amplification deadlock to prevent
            timers.stop(Timer.LOSS_DETECTION);
            return;
        }
        Deadline pto = ptoTimeAndSpace(now);
        if (pto != null) {
            timers.set(Timer.LOSS_DETECTION, pto.time());
        } else {
            timers.stop(Timer.LOSS_DETECTION);
        }
    }

    /**
     * The probe timeout of a space, without backoff: {@code smoothed_rtt + max(4 * rttvar,
     * kGranularity)}, plus the peer's {@code max_ack_delay} in the application data space.
     *
     * @param id the space
     * @return nanoseconds
     */
    /** Three times {@code pto}, or {@link Long#MAX_VALUE} past what a long counts: an initial RTT may be that long. */
    static long threeTimes(long pto) {
        return pto > Long.MAX_VALUE / 3 ? Long.MAX_VALUE : 3 * pto;
    }

    public long pto(SpaceId id) {
        long maxAckDelay = id == SpaceId.DATA ? ackFrequency.maxAckDelayForPto() : 0;
        return path.rtt.ptoBase() + maxAckDelay;
    }

    /**
     * Discards the Initial or Handshake space once its keys are no longer needed (RFC 9001 section
     * 4.9, RFC 9002 section 6.4): its keys, sent packets and in-flight bytes are dropped, and the PTO
     * backoff restarts.
     *
     * @param now the current time
     * @param id {@link SpaceId#INITIAL} or {@link SpaceId#HANDSHAKE}
     */
    public void discardSpace(long now, SpaceId id) {
        if (id == SpaceId.DATA) {
            throw new IllegalArgumentException("the application data space is never discarded");
        }
        PacketSpace space = space(id);
        space.keys = null;
        space.timeOfLastAckElicitingPacket = NanoClock.NONE;
        space.lossTime = NanoClock.NONE;
        space.lossProbes = 0;
        for (SentPacket p : space.sentPackets.clear()) {
            removeInFlight(p);
        }
        space.unackedNonAckElicitingTail = 0;
        ptoCount = 0;
        setLossDetectionTimer(now);
    }

    /**
     * Forgets the packets sent in the application data space without counting them lost, after the
     * server rejected 0-RTT: it never processed them (quinn's handling of rejected 0-RTT).
     *
     * @param now the current time
     * @return the packets, whose control frames may be queued again
     */
    public List<SentPacket> discardZeroRttPackets(long now) {
        PacketSpace space = space(SpaceId.DATA);
        List<SentPacket> out = new ArrayList<>(space.sentPackets.clear());
        for (SentPacket p : out) {
            removeInFlight(p);
        }
        space.timeOfLastAckElicitingPacket = NanoClock.NONE;
        space.lossTime = NanoClock.NONE;
        space.unackedNonAckElicitingTail = 0;
        setLossDetectionTimer(now);
        return out;
    }

    /**
     * Restarts {@link Timer#IDLE}: the idle timeout, but at least three PTOs (RFC 9000 section
     * 10.1).
     *
     * @param now the current time
     * @param id the space of the packet that prompted the reset
     * @param idleTimeout the negotiated idle timeout in nanoseconds, or 0 for none
     */
    public void resetIdleTimer(long now, SpaceId id, long idleTimeout) {
        if (idleTimeout <= 0) {
            return;
        }
        if (closed) {
            timers.stop(Timer.IDLE);
            return;
        }
        long timeout = Math.max(idleTimeout, threeTimes(pto(id)));
        // (A clock may start near the end of a long: past it, the time never comes.)
        timers.set(Timer.IDLE, now > Long.MAX_VALUE - timeout ? Long.MAX_VALUE : now + timeout);
    }

    /**
     * Sets {@link Timer#KEY_DISCARD} to three PTOs after a start time, when old keys may go (RFC
     * 9001 sections 4.9.3 and 6.5). The timer follows the current PTO: each new RTT estimate moves
     * it, see {@link #updateKeyDiscardTimer()}.
     *
     * @param start when the timer starts, such as when the key update was acknowledged
     * @param id the space whose PTO applies
     */
    public void setKeyDiscardTimer(long start, SpaceId id) {
        keyDiscardStart = start;
        keyDiscardSpace = id;
        timers.set(Timer.KEY_DISCARD, start + 3 * pto(id));
    }

    /**
     * Moves a running {@link Timer#KEY_DISCARD} to three of the current PTOs after its start. Old
     * keys are kept "for no more than three times the current PTO interval" (RFC 9001 section
     * 6.5), and the next key update waits for them to go. A PTO taken once, when the timer starts,
     * can be far from current: the first RTT sample of a handshake whose first flight was lost or
     * late spans the peer's probe timeout, about a second, which makes a PTO of three seconds
     * that the samples of the following packets bring down to milliseconds.
     */
    private void updateKeyDiscardTimer() {
        if (timers.isSet(Timer.KEY_DISCARD)) {
            timers.set(Timer.KEY_DISCARD, keyDiscardStart + 3 * pto(keyDiscardSpace));
        }
    }

    // ---------------------------------------------------------------------------------------
    // Statistics

    /**
     * Packets sent.
     *
     * @return the count
     */
    public long sentPackets() {
        return sentPacketCount;
    }

    /**
     * Bytes of datagrams sent, as UDP payloads, on every path.
     *
     * @return the count
     */
    public long sentBytes() {
        return sentBytesTotal;
    }

    /**
     * Bytes of datagrams received and taken by the connection, as UDP payloads, on every path.
     *
     * @return the count
     */
    public long receivedBytes() {
        return receivedBytesTotal;
    }

    /**
     * Probe timeouts so far: unlike {@link #ptoCount()}, never reset.
     *
     * @return the count
     */
    public long probeTimeouts() {
        return probeTimeoutCount;
    }

    /**
     * Packets deemed lost, not counting MTU probes.
     *
     * @return the count
     */
    public long lostPackets() {
        return lostPacketCount;
    }

    /**
     * Bytes of packets deemed lost.
     *
     * @return the count
     */
    public long lostBytes() {
        return lostByteCount;
    }

    /**
     * Congestion events, from loss or ECN.
     *
     * @return the count
     */
    public long congestionEvents() {
        return congestionEventCount;
    }

    /**
     * Congestion events found spurious.
     *
     * @return the count
     */
    public long spuriousCongestionEvents() {
        return spuriousCongestionEventCount;
    }

    /**
     * MTU probes lost.
     *
     * @return the count
     */
    public long lostMtuProbes() {
        return lostMtuProbeCount;
    }

    /**
     * MTU black holes detected.
     *
     * @return the count
     */
    public long blackHolesDetected() {
        return blackHoleCount;
    }

    // ---------------------------------------------------------------------------------------

    private void addInFlight(SentPacket p) {
        p.setPathGeneration(path.generation());
        path.addInFlight(p);
    }

    /** Takes a packet out of the in-flight counts of the path it was sent on, newest path first. */
    private void removeInFlight(SentPacket p) {
        if (!path.removeInFlight(p) && prevPath != null) {
            prevPath.removeInFlight(p);
        }
    }

    private static long saturatingMul(long a, long b) {
        long hi = Math.multiplyHigh(a, b);
        long lo = a * b;
        return (hi == 0 && lo >= 0) ? lo : Long.MAX_VALUE;
    }

    private static long saturatingAdd(long a, long b) {
        long r = a + b;
        return ((a ^ r) & (b ^ r)) < 0 ? Long.MAX_VALUE : r;
    }
}

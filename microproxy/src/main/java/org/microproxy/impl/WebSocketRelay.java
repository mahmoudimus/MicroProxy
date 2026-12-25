package org.microproxy.impl;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;
import java.util.zip.DataFormatException;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.http.WebSocketMessage;
import org.microproxy.simd.Simd;

/**
 * Relays an upgraded WebSocket connection frame by frame, for filters that watch frames, rewrite
 * them, or rewrite whole messages. {@link Tunnel} runs {@link #pump} once per direction, each on
 * its own thread.
 *
 * <ul>
 *   <li>Frames go to the frame hook one at a time. A frame that no hook changed is forwarded as
 *       it arrived; a changed one is encoded again (masked towards the server).
 *   <li>With a message hook, the data frames of a message (a text or binary frame and its
 *       continuations) are joined, after the frame hook has seen each, and the message hook sees
 *       the whole message. Control frames in between are forwarded at once. A message the hook
 *       returns unchanged keeps its fragmentation; a changed one goes out as a single frame. Hooks
 *       may return several messages, in either direction.
 *   <li>With permessage-deflate negotiated ({@link PerMessageDeflate}), hooks that rewrite see
 *       inflated payloads; the proxy deflates again with its own context on each hop.
 *   <li>A message longer than the limit (inflated, or while being joined) fails the connection
 *       with close code 1009 towards both peers; invalid compressed data fails it with 1002.
 *   <li>Hooks that may change or drop judge: what they cannot judge is not passed on. A hook that
 *       fails ends the connection with 1011, a frame too large to be shown with 1009 (unless the filters
 *       take it without its payload), and one that RFC 6455 does not allow, which a lenient peer may read
 *       some other way, with 1002.
 * </ul>
 *
 * <p>Joining messages, failing one that is too big with 1009, and keeping the original
 * fragmentation of a message no hook changed follow mitmproxy's {@code
 * mitmproxy/proxy/layers/websocket.py} (MIT licence; see NOTICE).
 */
final class WebSocketRelay {

    private static final System.Logger LOG = System.getLogger(WebSocketRelay.class.getName());
    private static final SecureRandom MASKS = new SecureRandom();
    /** The most bytes a control frame may have (RFC 6455 section 5.5). */
    private static final int MAX_CONTROL = 125;
    /** A payload's array begins with these: a frame's header may claim any length, and nothing more come. */
    private static final int FIRST = 16 * 1024;
    private static final byte[] NONE = new byte[0];
    /** What a fragment's entry in a message's list may take, besides its payload. */
    private static final int FRAGMENT = 32;
    /** An inflated payload is there three times: as it was inflated, as the hook's frame and in the message. */
    private static final int INFLATED_COPIES = 3;
    private static final int RSV1 = 0x4;
    /** Close codes (RFC 6455 section 7.4.1). */
    static final int CLOSE_PROTOCOL_ERROR = 1002;
    static final int CLOSE_MESSAGE_TOO_BIG = 1009;
    static final int CLOSE_INTERNAL_ERROR = 1011;
    /** A message buffer keeps at most this much capacity between messages. */
    private static final int KEEP = 16 * 1024;

    /** Sees each frame and returns the frame to forward, or null to drop it. */
    @FunctionalInterface
    interface FrameHandler {
        WebSocketFrame frame(WebSocketFrame frame, boolean fromClient);
    }

    /** Sees each whole message and returns the messages to send in its place. */
    @FunctionalInterface
    interface MessageHandler {
        List<WebSocketMessage> messages(WebSocketMessage message, boolean fromClient);
    }

    private final FrameHandler frames;
    private final MessageHandler messages;
    private final int maxFrameBuffer;
    private final int maxMessageSize;
    private final PerMessageDeflate.Params clientHop;
    private final PerMessageDeflate.Params serverHop;
    /** {@code websocket.*}: frames, messages, close codes and what compression saved. */
    private final ProtocolStats.WebSocketStats stats;
    private final ProtocolStats.HookStats frameHooks;
    private final ProtocolStats.HookStats messageHooks;
    /** Whether a hook may change or drop what it sees, so that nothing may pass it unseen. */
    private final boolean judged;
    private final boolean wholeFrames;
    /** Whether the frame hook is to judge every frame that is not too large for {@link #maxFrameBuffer}, or the connection ends. */
    private final boolean judgesFrames;
    private final HookFailures failures;
    private final org.microproxy.FlowContext flow;

    /** What the messages held whole are taken from; null for no limit but their own. */
    private final HeldBytes.Share held;

    private Output toServer;
    private Output toClient;
    private Inbound fromClient;
    private Inbound fromServer;

    /**
     * @param frames the frame hook, or null
     * @param messages the message hook, or null to relay frames without joining them
     * @param maxFrameBuffer frames with larger payloads are streamed and reported as truncated,
     *     unless they are compressed or belong to a message being joined
     * @param maxMessageSize the most bytes a message may have, joined or inflated
     * @param clientHop the permessage-deflate parameters agreed with the client, or null to relay
     *     its payloads as they are
     * @param serverHop the parameters agreed with the server, or null
     * @param stats the proxy's stats, of WebSockets and of the frame and message hooks
     * @param judgesFrames whether the frame hook may change or drop frames, rather than only watch
     * @param wholeFrames whether a frame larger than {@code maxFrameBuffer} fails the connection, as the
     *     frame hook is to judge no frame without its payload
     * @param failures what becomes of what a hook fails on
     * @param flow the exchange that opened the connection
     * @param held what the messages held whole are taken from, or null
     */
    WebSocketRelay(FrameHandler frames, MessageHandler messages, int maxFrameBuffer, int maxMessageSize,
            PerMessageDeflate.Params clientHop, PerMessageDeflate.Params serverHop, ProxyStats stats,
            boolean judgesFrames, boolean wholeFrames, HookFailures failures, org.microproxy.FlowContext flow,
            HeldBytes.Share held) {
        this.held = held;
        this.stats = stats.webSocket;
        this.frameHooks = stats.hooks.webSocketFrame;
        this.messageHooks = stats.hooks.webSocketMessage;
        this.frames = frames;
        this.messages = messages;
        this.maxFrameBuffer = maxFrameBuffer;
        this.maxMessageSize = maxMessageSize;
        this.clientHop = clientHop;
        this.serverHop = serverHop;
        this.judged = judgesFrames || messages != null;
        this.wholeFrames = wholeFrames;
        this.judgesFrames = judgesFrames && !failures.allow;
        this.failures = failures;
        this.flow = flow;
    }

    /** Whether frames are joined into messages. For tests. */
    boolean joinsMessages() {
        return messages != null;
    }

    /** Whether payloads are inflated on the client's and the server's hop. For tests. */
    boolean[] inflates() {
        return new boolean[] {clientHop != null, serverHop != null};
    }

    /** Binds the relay to the tunnel's two directions, before either is pumped. */
    void attach(Tunnel.Direction up, Tunnel.Direction down) {
        // The proxy is the client on the server's hop, and the server on the client's.
        toServer = new Output(up, true, serverHop == null ? null
                : new PerMessageDeflate.Compressor(serverHop.clientNoContextTakeover(), serverHop.clientMaxWindowBits()), stats);
        toClient = new Output(down, false, clientHop == null ? null
                : new PerMessageDeflate.Compressor(clientHop.serverNoContextTakeover(), clientHop.serverMaxWindowBits()), stats);
        fromClient = new Inbound(clientHop == null ? null
                : new PerMessageDeflate.Decompressor(clientHop.clientNoContextTakeover()));
        fromServer = new Inbound(serverHop == null ? null
                : new PerMessageDeflate.Decompressor(serverHop.serverNoContextTakeover()));
    }

    /** Frees the compressors once neither direction is being pumped. */
    void end() {
        if (toServer != null) toServer.end();
        if (toClient != null) toClient.end();
    }

    /** Parses, hands over and forwards frames from one peer until end-of-stream at a frame boundary. */
    void pump(Tunnel.Direction d) throws IOException {
        Inbound in = d.fromClient ? fromClient : fromServer;
        Output out = d.fromClient ? toServer : toClient;
        try {
            pump(d, in, out);
        } finally {
            if (in.inflate != null) in.inflate.end();
        }
    }

    private void pump(Tunnel.Direction d, Inbound in, Output out) throws IOException {
        byte[] head = new byte[14];
        while (true) {
            if (!d.readFully(head, 0, 2, true)) {
                return;
            }
            int length7 = head[1] & 0x7f;
            int pos = 2;
            long length;
            if (length7 == 126) {
                d.readFully(head, pos, 2, false);
                length = ((head[2] & 0xffL) << 8) | (head[3] & 0xffL);
                pos += 2;
            } else if (length7 == 127) {
                d.readFully(head, pos, 8, false);
                length = 0;
                for (int i = 0; i < 8; i++) {
                    length = (length << 8) | (head[pos + i] & 0xffL);
                }
                pos += 8;
                if (length < 0) {
                    if (judged) throw unreadable(d, CLOSE_PROTOCOL_ERROR, "invalid frame length");
                    // Not valid WebSocket framing: stop interpreting, keep relaying bytes.
                    LOG.log(Level.DEBUG, d.logPrefix + "invalid WebSocket frame length; relaying raw bytes");
                    d.write(head, 0, pos);
                    d.copyAll();
                    return;
                }
            } else {
                length = length7;
            }
            if ((head[1] & 0x80) != 0) {
                d.readFully(head, pos, 4, false);
                pos += 4;
            }
            byte[] header = Arrays.copyOf(head, pos);
            boolean fin = (header[0] & 0x80) != 0;
            int rsv = (header[0] >> 4) & 0x7;
            int opcode = header[0] & 0x0f;
            boolean data = isData(opcode);
            if (judged) {
                String problem = problem(in, fin, rsv, opcode, length);
                if (problem != null) throw unreadable(d, CLOSE_PROTOCOL_ERROR, problem);
            }

            if (data && opcode != WebSocketFrame.OPCODE_CONTINUATION) {
                if (in.active && (messages != null || in.compressed)) {
                    throw fail(d, CLOSE_PROTOCOL_ERROR, "new message before the last one ended");
                }
                in.start(opcode, (rsv & RSV1) != 0 && in.inflate != null);
            } else if (data && !in.active && messages != null) {
                throw fail(d, CLOSE_PROTOCOL_ERROR, "continuation frame outside a message");
            }
            boolean compressed = data && in.active && in.compressed;
            boolean join = data && in.active && messages != null;

            boolean buffered;
            int copies = 1;
            byte[] payload = null;
            // What was read of a payload that found no room, which goes on in pieces.
            byte[] begun = NONE;
            if (compressed || join) {
                // Compressed frames are inflated and joined frames kept, whatever their size.
                if (length > maxMessageSize || join && !compressed && in.message.size() + length > maxMessageSize) {
                    throw fail(d, CLOSE_MESSAGE_TOO_BIG, "message too big");
                }
                buffered = true;
                copies = HeldBytes.COPIES;
            } else {
                buffered = length <= maxFrameBuffer;
                if (!buffered && wholeFrames) throw unreadable(d, CLOSE_MESSAGE_TOO_BIG, "frame too big");
            }
            if (buffered) {
                // (A control frame is small and goes on at once. Any other counts, however small: many make a message.)
                payload = in.read(d, (int) length, data || length > MAX_CONTROL ? copies : 0);
                if (payload.length < length) {
                    if (compressed || join) throw fail(d, CLOSE_MESSAGE_TOO_BIG, "no room for the message");
                    // (Another connection can bring this about: a hook that takes large frames unseen did not mean these.)
                    if (judgesFrames) throw unreadable(d, CLOSE_MESSAGE_TOO_BIG, "no room for the frame");
                    begun = payload;
                    payload = null;
                    buffered = false;
                }
            }
            stats.framesRx.inc();
            if (opcode == WebSocketFrame.OPCODE_CLOSE) closeCode(header, payload, length);
            WebSocketFrame wire = new WebSocketFrame(header, payload, length);
            WebSocketFrame seen = wire;
            if (compressed) {
                PerMessageDeflate.Buffer plain = new PerMessageDeflate.Buffer((int) Math.min(length * 4, KEEP));
                try {
                    plain.taker(n -> in.hold(INFLATED_COPIES * n));
                    in.inflate.inflate(wire.payload(), fin, plain, maxMessageSize - in.inflated);
                } catch (PerMessageDeflate.TooBigException e) {
                    throw fail(d, CLOSE_MESSAGE_TOO_BIG, "message too big");
                } catch (DataFormatException e) {
                    throw fail(d, CLOSE_PROTOCOL_ERROR, "invalid compressed data");
                }
                in.inflated += plain.size();
                seen = new WebSocketFrame(header(fin, rsv & ~RSV1, opcode, plain.size(), false), plain.toArray(),
                        plain.size());
            }

            WebSocketFrame result = frames == null ? seen : handle(seen, d);
            if (join) {
                collect(d, in, out, seen, result);
                if (fin) finishMessage(d, in);
            } else {
                forward(d, in, out, header, wire, result, seen, begun, length);
                // (Nothing waits for the rest of a message that is not joined.)
                if (messages == null) in.release();
                if (data && fin) in.end();
            }
        }
    }

    /**
     * What RFC 6455 section 5 forbids in a frame's header, or null: opcodes and RSV bits that nothing
     * agreed on defines, and control frames that are fragmented or too long. No hook would know what
     * to make of them.
     */
    private static String problem(Inbound in, boolean fin, int rsv, int opcode, long length) {
        boolean control = opcode >= WebSocketFrame.OPCODE_CLOSE;
        if (opcode > (control ? WebSocketFrame.OPCODE_PONG : WebSocketFrame.OPCODE_BINARY)) return "reserved opcode";
        // (Compression is agreed as RSV1 on a message's first frame: RFC 7692 section 6.)
        boolean first = !control && opcode != WebSocketFrame.OPCODE_CONTINUATION;
        if (rsv != 0 && !(rsv == RSV1 && first && in.inflate != null)) return "reserved bits";
        return control && (!fin || length > 125) ? "invalid control frame" : null;
    }

    /** {@link #fail} for a frame that a hook was to judge and cannot be shown, counted. */
    private IOException unreadable(Tunnel.Direction d, int code, String reason) {
        stats.unjudged.inc();
        HookFailures.mark(flow, "WebSocket");
        return fail(d, code, reason);
    }

    /** Counts a close frame by its status code: 1005 (none received) when it has none. */
    private void closeCode(byte[] header, byte[] payload, long length) {
        if (payload == null || length < 2) {
            stats.closeCode(1005).inc();
            return;
        }
        int b0 = payload[0];
        int b1 = payload[1];
        if ((header[1] & 0x80) != 0) {
            // A client's frame: its payload is masked with the header's last four bytes.
            b0 ^= header[header.length - 4];
            b1 ^= header[header.length - 3];
        }
        stats.closeCode(((b0 & 0xff) << 8) | (b1 & 0xff)).inc();
    }

    /** Opcodes 0-2: frames that carry a message's data. */
    private static boolean isData(int opcode) {
        return opcode <= WebSocketFrame.OPCODE_BINARY;
    }

    /** The handler's verdict. One that fails, or returns a truncated frame of its own, gives none. */
    private WebSocketFrame handle(WebSocketFrame frame, Tunnel.Direction d) throws IOException {
        long start = frameHooks.start();
        boolean returned = false;
        try {
            WebSocketFrame out = frames.frame(frame, d.fromClient);
            returned = true;
            frameHooks.end(start);
            if (out != null && out != frame && out.isTruncated()) {
                throw new IllegalStateException("the hook returned a truncated frame");
            }
            frameHooks.outcome(frame, out);
            return out;
        } catch (Throwable e) {
            if (returned) frameHooks.errors.inc();
            else frameHooks.failed(start);
            if (hookFailed(d, "WebSocket frame", e)) return frame;
            throw fail(d, CLOSE_INTERNAL_ERROR, "internal error");
        }
    }

    /** Whether what the hook was given goes on as it came. */
    private boolean hookFailed(Tunnel.Direction d, String hook, Throwable e) {
        return failures.passes(LOG, d.logPrefix, hook, "closing the connection (" + CLOSE_INTERNAL_ERROR + ")", flow, e);
    }

    /** Sends one frame on, as it came or as the frame hook made it. */
    private void forward(Tunnel.Direction d, Inbound in, Output out, byte[] header, WebSocketFrame wire,
            WebSocketFrame result, WebSocketFrame seen, byte[] begun, long length) throws IOException {
        boolean buffered = !wire.isTruncated();
        if (result == null) {
            if (!buffered) d.skip(length - begun.length);
            return;
        }
        if (result == wire) {
            // Untouched and never inflated: the bytes as they came.
            out.raw(d, header, buffered ? wire : null, begun, length);
            return;
        }
        if (!buffered) d.skip(length - begun.length);
        grown(d, in, result.payloadLength() - (seen.isTruncated() ? 0 : seen.payloadLength()));
        out.frame(result, in.compressed);
    }

    /** A filter made something {@code n} bytes larger of what was held; fewer give nothing back until the message's end. */
    private void grown(Tunnel.Direction d, Inbound in, long n) throws IOException {
        if (n > 0 && !in.hold(HeldBytes.COPIES * n)) throw fail(d, CLOSE_MESSAGE_TOO_BIG, "no room for the message");
    }

    /** Adds the frame hook's verdict on a data frame to the message being joined. */
    private void collect(Tunnel.Direction d, Inbound in, Output out, WebSocketFrame seen, WebSocketFrame result)
            throws IOException {
        if (result == null) {
            in.modified = true;
            return;
        }
        if (result != seen) in.modified = true;
        if (!isData(result.opcode())) {
            // The hook made a control frame of it: that goes on now.
            out.frame(result, false);
            return;
        }
        byte[] piece = result.payload();
        if (in.message.size() + (long) piece.length > maxMessageSize) {
            throw fail(d, CLOSE_MESSAGE_TOO_BIG, "message too big");
        }
        grown(d, in, piece.length - seen.payloadLength());
        if (in.fragments.isEmpty() && result.opcode() != WebSocketFrame.OPCODE_CONTINUATION) {
            in.type = result.opcode();
        }
        // (An empty one costs its sender a header, and has an entry here too.)
        if (!in.hold(FRAGMENT)) throw fail(d, CLOSE_MESSAGE_TOO_BIG, "no room for the message");
        in.message.append(piece, 0, piece.length);
        in.fragments.add(piece.length);
    }

    /** Hands a whole message to the message hook and sends what it returns. */
    private void finishMessage(Tunnel.Direction d, Inbound in) throws IOException {
        WebSocketMessage.Type type = in.type == WebSocketFrame.OPCODE_TEXT
                ? WebSocketMessage.Type.TEXT : WebSocketMessage.Type.BINARY;
        WebSocketMessage message = new WebSocketMessage(type, in.message.toArray(), d.fromClient);
        List<WebSocketMessage> results;
        stats.messagesRx.inc();
        long start = messageHooks.start();
        try {
            results = messages.messages(message, d.fromClient);
            messageHooks.end(start);
            if (results == null || results.isEmpty()) {
                messageHooks.drops.inc();
            } else if (results.size() != 1 || results.get(0) != message) {
                messageHooks.rewrites.inc();
            }
        } catch (Throwable e) {
            messageHooks.failed(start);
            if (!hookFailed(d, "WebSocket message", e)) throw fail(d, CLOSE_INTERNAL_ERROR, "internal error");
            results = List.of(message);
        }
        if (results != null) {
            long made = 0;
            for (WebSocketMessage m : results) if (m != null && m != message) made += m.length();
            grown(d, in, made - in.message.size());
            for (WebSocketMessage m : results) {
                if (m == null) continue;
                stats.messagesTx.inc();
                boolean sameWay = m.fromClient() == d.fromClient;
                Output o = m.fromClient() ? toServer : toClient;
                // Mirror the sender's choice to compress; a message sent back is compressed if it can be.
                boolean compress = o.compressor != null && (in.compressed || !sameWay);
                if (sameWay && !in.modified && in.fragments.size() > 1 && (m == message || m.equals(message))) {
                    o.fragments(type.opcode(), in.message.array(), in.fragments, compress);
                } else {
                    o.message(m.type().opcode(), m.payload(), compress);
                }
            }
        }
        in.end();
    }

    /**
     * Fails the connection (RFC 6455 section 7.1.7): a close frame with {@code code} to both
     * peers, then the exception that ends the relay.
     */
    private IOException fail(Tunnel.Direction d, int code, String reason) {
        LOG.log(Level.DEBUG, d.logPrefix + "failing the WebSocket connection (" + code + "): " + reason
                + (d.fromClient ? " from the client" : " from the server"));
        for (Output o : new Output[] {toClient, toServer}) {
            try {
                o.close(code, reason);
            } catch (IOException e) {
                // that side is gone already
            }
        }
        // The ends, once both have their frame: a stream of HTTP/2 or HTTP/3 that is only reset next would
        // take the frame with it, before its peer has read it.
        for (Output o : new Output[] {toClient, toServer}) {
            try {
                o.d.halfClose();
            } catch (IOException | UnsupportedOperationException e) {
                // that side is gone already
            }
        }
        return new IOException("WebSocket connection failed: " + reason);
    }

    static byte[] header(boolean fin, int rsv, int opcode, int length, boolean masked) {
        int lengthBytes = length < 126 ? 0 : length <= 0xffff ? 2 : 8;
        byte[] head = new byte[2 + lengthBytes + (masked ? 4 : 0)];
        head[0] = (byte) ((fin ? 0x80 : 0) | rsv << 4 | opcode);
        int mask = masked ? 0x80 : 0;
        if (lengthBytes == 0) {
            head[1] = (byte) (mask | length);
        } else if (lengthBytes == 2) {
            head[1] = (byte) (mask | 126);
            head[2] = (byte) (length >> 8);
            head[3] = (byte) length;
        } else {
            head[1] = (byte) (mask | 127);
            for (int i = 0; i < 8; i++) {
                head[2 + i] = (byte) ((long) length >> (56 - 8 * i));
            }
        }
        return head;
    }

    /** What one peer has sent of the current message. Used only by the thread reading that peer. */
    private final class Inbound {
        /** What is held of the current message. */
        private long holds;

        /** Takes {@code n} bytes for the message; false without room for them. */
        boolean hold(long n) {
            if (held == null) return true;
            if (!held.offer(n)) return false;
            holds += n;
            return true;
        }

        /**
         * Reads a frame's payload of {@code length} bytes into an array that grows as they come, each
         * counted {@code copies} times (0: not at all); only the first of them if there is no room for more.
         */
        byte[] read(Tunnel.Direction d, int length, int copies) throws IOException {
            byte[] b = new byte[Math.min(length, FIRST)];
            if (!hold((long) copies * b.length)) return NONE;
            for (int n = 0; n < length; ) {
                if (n == b.length) {
                    int more = Math.min(length - n, n);
                    if (!hold((long) copies * more)) return b;
                    b = Arrays.copyOf(b, n + more);
                }
                d.readFully(b, n, b.length - n, false);
                n = b.length;
            }
            return b;
        }

        /** Gives back what was taken: nothing of the message is held any more. */
        void release() {
            if (held != null) held.give(holds);
            holds = 0;
        }

        final PerMessageDeflate.Decompressor inflate;
        /** Whether a message has started and not ended. */
        boolean active;
        /** Whether the current message is compressed (RSV1 on its first frame). */
        boolean compressed;
        /** The current message's inflated bytes so far, for the limit. */
        long inflated;
        /** The opcode the joined message gets. */
        int type;
        /** The joined payload and the sizes of the pieces it was joined from. */
        final PerMessageDeflate.Buffer message = new PerMessageDeflate.Buffer(256);
        final List<Integer> fragments = new ArrayList<>();
        /** Whether the frame hook changed or dropped any frame of the message. */
        boolean modified;

        Inbound(PerMessageDeflate.Decompressor inflate) {
            this.inflate = inflate;
        }

        void start(int opcode, boolean compressed) {
            end();
            active = true;
            this.compressed = compressed;
            type = opcode;
        }

        void end() {
            active = false;
            compressed = false;
            inflated = 0;
            modified = false;
            release();
            message.clear(KEEP);
            fragments.clear();
        }
    }

    /**
     * Writes frames to one peer. Both directions' threads may write to it (a hook can send a
     * message back), so every frame is written whole under the lock, and the compressor that
     * belongs to this hop is used only under it.
     */
    private static final class Output {
        private final ReentrantLock lock = new ReentrantLock();
        private final Tunnel.Direction d;
        private final boolean masked;
        final PerMessageDeflate.Compressor compressor;
        /** Whether the message being forwarded frame by frame is compressed. */
        private boolean streaming;
        private boolean ended;
        private final ProtocolStats.WebSocketStats stats;

        Output(Tunnel.Direction d, boolean masked, PerMessageDeflate.Compressor compressor,
                ProtocolStats.WebSocketStats stats) {
            this.d = d;
            this.masked = masked;
            this.compressor = compressor;
            this.stats = stats;
        }

        /** Counts what compressing {@code len} bytes into {@code c} saved. */
        private void saved(int len, PerMessageDeflate.Buffer c) {
            if (len > c.size()) stats.deflateBytesSaved.add(len - c.size());
        }

        /**
         * Forwards a frame as it arrived: its bytes, or its header and then its payload streamed
         * from {@code from} when it was too large to buffer.
         *
         * @param wire the buffered frame, or null to stream {@code length} bytes, of which {@code begun} were read
         */
        void raw(Tunnel.Direction from, byte[] header, WebSocketFrame wire, byte[] begun, long length) throws IOException {
            lock.lock();
            try {
                check();
                int opcode = header[0] & 0x0f;
                if (isData(opcode) && opcode != WebSocketFrame.OPCODE_CONTINUATION) {
                    streaming = false;
                }
                d.write(header, 0, header.length);
                stats.framesTx.inc();
                if (wire != null) {
                    byte[] bytes = wire.rawBytes();
                    d.write(bytes, header.length, bytes.length - header.length);
                } else {
                    d.write(begun, 0, begun.length);
                    from.copy(length - begun.length);
                }
                d.flush();
            } finally {
                lock.unlock();
            }
        }

        /**
         * Sends a frame of a message relayed frame by frame (or a control frame), compressing
         * data frames when the message is compressed on this hop.
         *
         * @param inboundCompressed whether the message arrived compressed (decides for its first frame)
         */
        void frame(WebSocketFrame frame, boolean inboundCompressed) throws IOException {
            byte[] payload = frame.payload();
            int opcode = frame.opcode();
            int rsv = frame.rsv();
            lock.lock();
            try {
                check();
                if (!isData(opcode)) {
                    write(frame.isFinal(), rsv, opcode, payload, 0, payload.length);
                } else {
                    boolean first = opcode != WebSocketFrame.OPCODE_CONTINUATION;
                    if (first) streaming = compressor != null && inboundCompressed;
                    rsv &= ~RSV1;
                    if (streaming) {
                        PerMessageDeflate.Buffer c = compressor.deflate(payload, 0, payload.length, frame.isFinal());
                        saved(payload.length, c);
                        write(frame.isFinal(), first ? rsv | RSV1 : rsv, opcode, c.array(), 0, c.size());
                    } else {
                        write(frame.isFinal(), rsv, opcode, payload, 0, payload.length);
                    }
                    if (frame.isFinal()) streaming = false;
                }
                d.flush();
            } finally {
                lock.unlock();
            }
        }

        /** Sends a whole message as one frame. */
        void message(int opcode, byte[] payload, boolean compress) throws IOException {
            lock.lock();
            try {
                check();
                if (compress) {
                    PerMessageDeflate.Buffer c = compressor.deflate(payload, 0, payload.length, true);
                    saved(payload.length, c);
                    write(true, RSV1, opcode, c.array(), 0, c.size());
                } else {
                    write(true, 0, opcode, payload, 0, payload.length);
                }
                d.flush();
            } finally {
                lock.unlock();
            }
        }

        /** Sends a whole message split as it arrived. */
        void fragments(int opcode, byte[] payload, List<Integer> sizes, boolean compress) throws IOException {
            lock.lock();
            try {
                check();
                int off = 0;
                for (int i = 0; i < sizes.size(); i++) {
                    int len = sizes.get(i);
                    boolean fin = i == sizes.size() - 1;
                    int op = i == 0 ? opcode : WebSocketFrame.OPCODE_CONTINUATION;
                    if (compress) {
                        PerMessageDeflate.Buffer c = compressor.deflate(payload, off, len, fin);
                        saved(len, c);
                        write(fin, i == 0 ? RSV1 : 0, op, c.array(), 0, c.size());
                    } else {
                        write(fin, 0, op, payload, off, len);
                    }
                    off += len;
                }
                d.flush();
            } finally {
                lock.unlock();
            }
        }

        /** Sends a close frame, the last. */
        void close(int code, String reason) throws IOException {
            byte[] text = reason.getBytes(StandardCharsets.UTF_8);
            byte[] body = new byte[2 + text.length];
            body[0] = (byte) (code >> 8);
            body[1] = (byte) code;
            System.arraycopy(text, 0, body, 2, text.length);
            lock.lock();
            try {
                check();
                write(true, 0, WebSocketFrame.OPCODE_CLOSE, body, 0, body.length);
                d.flush();
                ended = true;
            } finally {
                lock.unlock();
            }
        }

        void end() {
            lock.lock();
            try {
                ended = true;
                if (compressor != null) compressor.end();
            } finally {
                lock.unlock();
            }
        }

        private void check() throws IOException {
            if (ended) throw new IOException("WebSocket relay ended");
        }

        private void write(boolean fin, int rsv, int opcode, byte[] payload, int off, int len) throws IOException {
            stats.framesTx.inc();
            byte[] head = header(fin, rsv, opcode, len, masked);
            if (!masked) {
                d.write(head, 0, head.length);
                d.write(payload, off, len);
                return;
            }
            int key = MASKS.nextInt();
            int k = head.length - 4;
            head[k] = (byte) (key >> 24);
            head[k + 1] = (byte) (key >> 16);
            head[k + 2] = (byte) (key >> 8);
            head[k + 3] = (byte) key;
            byte[] body = Arrays.copyOfRange(payload, off, off + len);
            Simd.xorMask(body, 0, len, key);
            d.write(head, 0, head.length);
            d.write(body, 0, len);
        }
    }
}

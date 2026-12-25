package org.microproxy.starlark;

import com.google.common.collect.ImmutableMap;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkBytes;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.syntax.StarlarkType;
import org.microproxy.thirdparty.starlark.syntax.TypeConstructor;
import org.microproxy.thirdparty.starlark.syntax.TypeContext;
import org.microproxy.thirdparty.starlark.syntax.Types;

/**
 * The Starlark types of the values scripts receive, named so that scripts can annotate with them
 * ({@code def on_request(req: Request, ctx: Context) -> Response | None}). The checker learns
 * the type of every field, so a misspelt field or a wrong-typed use fails when the script loads.
 *
 * <p>The values are {@code Structure}s, whose default type is an anonymous struct; they return
 * these named types instead, and name them as the types of builtins that return them (through
 * {@code getAssociatedTypeConstructor}), so {@code response(...)} is a {@code Response}.
 */
final class ScriptType extends StarlarkType {

    private static final StarlarkType BYTES =
            Starlark.getStarlarkType(StarlarkBytes.of(null, new byte[0]), StarlarkSemantics.DEFAULT);

    /** What an HTTP/2 or HTTP/3 frame's fields are when its type may have none. */
    private static final StarlarkType BODY = Types.union(BYTES, Types.NONE);

    private static final StarlarkType TEXT = Types.union(Types.STR, Types.NONE);

    /** A mapping from names to values, as {@code headers[name]} reads and assigns. */
    static final StarlarkType HEADERS = new HeadersType();

    static final ScriptType REQUEST = new ScriptType("Request", ScriptRequest.class, ImmutableMap.<String, StarlarkType>builder()
            .put("method", Types.STR)
            .put("uri", Types.STR)
            .put("url", Types.STR)
            .put("scheme", Types.STR)
            .put("host", Types.STR)
            .put("port", Types.INT)
            .put("path", Types.STR)
            .put("normalized_path", Types.union(Types.STR, Types.NONE))
            .put("query", Types.STR)
            .put("headers", HEADERS)
            .put("body", BYTES)
            .put("text", Types.STR)
            .put("has_body", Types.BOOL)
            .put("has_text", Types.BOOL)
            .put("http_version", Types.STR)
            .put("mirror", Types.union(Types.BOOL, Types.STR, Types.NONE))
            .buildOrThrow(), true);

    private static final StarlarkType MILLIS = Types.union(Types.FLOAT, Types.NONE);

    static final ScriptType RESPONSE = new ScriptType("Response", ScriptResponse.class, ImmutableMap.of(
            "status", Types.INT,
            "reason", Types.STR,
            "headers", HEADERS,
            "body", BYTES,
            "text", Types.STR,
            "has_body", Types.BOOL,
            "has_text", Types.BOOL,
            "source", Types.union(Types.STR, Types.NONE),
            "upstream_status", Types.union(Types.INT, Types.NONE)), true);

    static final ScriptType TIMINGS = new ScriptType("Timings", ScriptTimings.class, ImmutableMap.of(
            "dns_ms", MILLIS,
            "connect_ms", MILLIS,
            "tls_ms", MILLIS,
            "client_tls_ms", MILLIS,
            "ttfb_ms", MILLIS,
            "total_ms", MILLIS), false);

    static final ScriptType SCRIPT_STATS = new ScriptType("ScriptStats", ScriptUsageValue.class, ImmutableMap.of(
            "calls", Types.INT,
            "time_ms", Types.FLOAT,
            "steps", Types.INT,
            "alloc_bytes", Types.INT), false);

    static final ScriptType CLIENT_HELLO = new ScriptType("ClientHello", ScriptClientHello.class, ImmutableMap.of(
            "sni", Types.union(Types.STR, Types.NONE),
            "alpn", Types.list(Types.STR),
            "versions", Types.list(Types.STR),
            "cipher_suites", Types.list(Types.INT)), false);

    static final ScriptType FAILURE = new ScriptType("Failure", ScriptFailure.class, ImmutableMap.of(
            "kind", Types.STR,
            "status", Types.INT,
            "host", Types.union(Types.STR, Types.NONE),
            "message", Types.STR), false);

    static final ScriptType CONTEXT = new ScriptType("Context", ScriptContext.class, ImmutableMap.<String, StarlarkType>builder()
            .put("client_ip", Types.STR)
            .put("client_port", Types.INT)
            .put("user", Types.union(Types.STR, Types.NONE))
            .put("connection_id", Types.INT)
            .put("tls", Types.BOOL)
            .put("vars", Types.dict(Types.ANY, Types.ANY))
            .put("timings", TIMINGS)
            .put("script_stats", SCRIPT_STATS)
            .put("client_hello", Types.union(CLIENT_HELLO, Types.NONE))
            .put("forwarded_via", Types.union(Types.STR, Types.NONE))
            .put("tunnel_backend", Types.union(Types.STR, Types.NONE))
            .put("socks_version", Types.union(Types.INT, Types.NONE))
            .put("transparent_quic", Types.BOOL)
            .put("early_data", Types.BOOL)
            .put("protocol", Types.union(Types.STR, Types.NONE))
            .put("failure", Types.union(FAILURE, Types.NONE))
            .put("response_flags", Types.list(Types.STR))
            .put("response_code_details", Types.union(Types.STR, Types.NONE))
            .put("trace_id", Types.union(Types.STR, Types.NONE))
            .put("span_id", Types.union(Types.STR, Types.NONE))
            .put("client_cert", Types.union(Types.dict(Types.STR, Types.ANY), Types.NONE))
            .put("route", Types.union(Types.dict(Types.STR, Types.ANY), Types.NONE))
            .put("identity", Types.union(Types.dict(Types.STR, Types.ANY), Types.NONE))
            .buildOrThrow(), false);

    static final ScriptType FRAME = new ScriptType("WebSocketFrame", ScriptFrame.class, ImmutableMap.<String, StarlarkType>builder()
            .put("type", Types.STR)
            .put("opcode", Types.INT)
            .put("fin", Types.BOOL)
            .put("from_client", Types.BOOL)
            .put("truncated", Types.BOOL)
            .put("length", Types.INT)
            .put("text", Types.STR)
            .put("has_text", Types.BOOL)
            .put("payload", BYTES)
            .buildOrThrow(), true);

    /** A whole WebSocket message ({@code on_websocket_message}); named {@code WebSocketMessage}. */
    static final ScriptType WEBSOCKET_MESSAGE = new ScriptType("WebSocketMessage", ScriptWebSocketMessage.class,
            ImmutableMap.of(
                    "type", Types.STR,
                    "from_client", Types.BOOL,
                    "length", Types.INT,
                    "text", Types.STR,
                    "has_text", Types.BOOL,
                    "payload", BYTES),
            true);

    private static final StarlarkType INT_OR_NONE = Types.union(Types.INT, Types.NONE);

    /** An HTTP/2 or HTTP/3 frame ({@code on_frame}); named {@code Frame}. */
    static final ScriptType HTTP_FRAME = new ScriptType("Frame", ScriptHttpFrame.class, ImmutableMap.<String, StarlarkType>builder()
            .put("protocol", Types.STR)
            .put("type", Types.STR)
            .put("type_code", Types.INT)
            .put("stream_id", Types.INT)
            .put("end_stream", Types.BOOL)
            .put("direction", TEXT)
            .put("ack", Types.BOOL)
            .put("payload", BODY)
            .put("text", TEXT)
            .put("has_text", Types.BOOL)
            .put("headers", Types.union(HEADERS, Types.NONE))
            .put("settings", Types.union(Types.dict(Types.STR, Types.INT), Types.NONE))
            .put("error_code", INT_OR_NONE)
            .put("error", TEXT)
            .put("debug_data", BODY)
            .put("last_stream_id", INT_OR_NONE)
            .buildOrThrow(), true);

    static final ScriptType FRAME_CONTEXT = new ScriptType("FrameContext", ScriptFrameContext.class, ImmutableMap.of(
            "protocol", Types.STR,
            "connection_id", Types.INT,
            "stream_id", Types.INT,
            "client_ip", Types.STR,
            "client_port", Types.INT,
            "server", TEXT), false);

    /** Bytes of a raw TCP tunnel ({@code on_tcp_message}); named {@code TcpMessage}. */
    static final ScriptType TCP_MESSAGE = new ScriptType("TcpMessage", ScriptTcpMessage.class, ImmutableMap.of(
            "data", BYTES,
            "text", Types.STR,
            "has_text", Types.BOOL,
            "from_client", Types.BOOL,
            "timestamp", Types.FLOAT), true);

    /** A raw TCP tunnel ({@code on_tcp_start}, {@code on_tcp_message}, {@code on_tcp_end}); named {@code TcpContext}. */
    static final ScriptType TCP_CONTEXT = new ScriptType("TcpContext", ScriptTcpContext.class, ImmutableMap.<String, StarlarkType>builder()
            .put("connection_id", Types.INT)
            .put("client_ip", Types.STR)
            .put("client_port", Types.INT)
            .put("host", Types.STR)
            .put("port", Types.INT)
            .put("server", Types.STR)
            .put("tls", Types.BOOL)
            .put("sni", TEXT)
            .put("alpn", TEXT)
            .put("vars", Types.dict(Types.ANY, Types.ANY))
            .put("error", TEXT)
            .buildOrThrow(), false);

    /** One datagram of a UDP flow ({@code on_udp_message}); named {@code UdpMessage}. */
    static final ScriptType UDP_MESSAGE = new ScriptType("UdpMessage", ScriptUdpMessage.class, ImmutableMap.of(
            "data", BYTES,
            "text", Types.STR,
            "has_text", Types.BOOL,
            "from_client", Types.BOOL,
            "timestamp", Types.FLOAT), true);

    /** A UDP flow ({@code on_udp_start}, {@code on_udp_message}, {@code on_udp_end}); named {@code UdpContext}. */
    static final ScriptType UDP_CONTEXT = new ScriptType("UdpContext", ScriptUdpContext.class, ImmutableMap.<String, StarlarkType>builder()
            .put("connection_id", Types.INT)
            .put("client_ip", Types.STR)
            .put("client_port", Types.INT)
            .put("host", Types.STR)
            .put("port", Types.INT)
            .put("server", Types.STR)
            .put("address", Types.STR)
            .put("vars", Types.dict(Types.ANY, Types.ANY))
            .buildOrThrow(), false);

    /**
     * Bytes of an intercepted QUIC connection ({@code on_quic_stream_data}, {@code on_quic_message},
     * {@code on_quic_datagram}); named {@code QuicMessage}.
     */
    static final ScriptType QUIC_MESSAGE = new ScriptType("QuicMessage", ScriptQuicMessage.class, ImmutableMap.of(
            "data", BYTES,
            "text", Types.STR,
            "has_text", Types.BOOL,
            "from_client", Types.BOOL,
            "stream_id", INT_OR_NONE,
            "timestamp", Types.FLOAT), true);

    /** An intercepted QUIC connection or stream ({@code on_quic_*} hooks); named {@code QuicContext}. */
    static final ScriptType QUIC_CONTEXT = new ScriptType("QuicContext", ScriptQuicContext.class, ImmutableMap.<String, StarlarkType>builder()
            .put("connection_id", Types.INT)
            .put("client_ip", Types.STR)
            .put("client_port", Types.INT)
            .put("host", Types.STR)
            .put("port", Types.INT)
            .put("server", Types.STR)
            .put("address", Types.STR)
            .put("sni", TEXT)
            .put("alpn", TEXT)
            .put("masque", Types.BOOL)
            .put("stream_id", INT_OR_NONE)
            .put("bidirectional", Types.union(Types.BOOL, Types.NONE))
            .put("client_initiated", Types.union(Types.BOOL, Types.NONE))
            .put("vars", Types.dict(Types.ANY, Types.ANY))
            .put("error", TEXT)
            .buildOrThrow(), false);

    static final ScriptType PROTO_FIXED = new ScriptType("ProtoFixed", ProtoFixed.class, ImmutableMap.of(
            "bits", Types.INT,
            "value", Types.INT,
            "signed", Types.INT,
            "float", Types.FLOAT), false);

    static final ScriptType PROTO_GROUP = new ScriptType("ProtoGroup", ProtoGroup.class, ImmutableMap.of(
            "fields", Types.dict(Types.ANY, Types.ANY)), false);

    static final TypeConstructor REQUEST_CONSTRUCTOR = Types.wrapType("Request", REQUEST);
    static final TypeConstructor RESPONSE_CONSTRUCTOR = Types.wrapType("Response", RESPONSE);
    static final TypeConstructor HEADERS_CONSTRUCTOR = Types.wrapType("Headers", HEADERS);
    static final TypeConstructor CONTEXT_CONSTRUCTOR = Types.wrapType("Context", CONTEXT);
    static final TypeConstructor FRAME_CONSTRUCTOR = Types.wrapType("WebSocketFrame", FRAME);
    static final TypeConstructor WEBSOCKET_MESSAGE_CONSTRUCTOR = Types.wrapType("WebSocketMessage", WEBSOCKET_MESSAGE);
    static final TypeConstructor FAILURE_CONSTRUCTOR = Types.wrapType("Failure", FAILURE);
    static final TypeConstructor TIMINGS_CONSTRUCTOR = Types.wrapType("Timings", TIMINGS);
    static final TypeConstructor SCRIPT_STATS_CONSTRUCTOR = Types.wrapType("ScriptStats", SCRIPT_STATS);
    static final TypeConstructor PROTO_FIXED_CONSTRUCTOR = Types.wrapType("ProtoFixed", PROTO_FIXED);
    static final TypeConstructor PROTO_GROUP_CONSTRUCTOR = Types.wrapType("ProtoGroup", PROTO_GROUP);
    static final TypeConstructor HTTP_FRAME_CONSTRUCTOR = Types.wrapType("Frame", HTTP_FRAME);
    static final TypeConstructor FRAME_CONTEXT_CONSTRUCTOR = Types.wrapType("FrameContext", FRAME_CONTEXT);
    static final TypeConstructor CLIENT_HELLO_CONSTRUCTOR = Types.wrapType("ClientHello", CLIENT_HELLO);
    static final TypeConstructor TCP_MESSAGE_CONSTRUCTOR = Types.wrapType("TcpMessage", TCP_MESSAGE);
    static final TypeConstructor TCP_CONTEXT_CONSTRUCTOR = Types.wrapType("TcpContext", TCP_CONTEXT);
    static final TypeConstructor UDP_MESSAGE_CONSTRUCTOR = Types.wrapType("UdpMessage", UDP_MESSAGE);
    static final TypeConstructor UDP_CONTEXT_CONSTRUCTOR = Types.wrapType("UdpContext", UDP_CONTEXT);
    static final TypeConstructor QUIC_MESSAGE_CONSTRUCTOR = Types.wrapType("QuicMessage", QUIC_MESSAGE);
    static final TypeConstructor QUIC_CONTEXT_CONSTRUCTOR = Types.wrapType("QuicContext", QUIC_CONTEXT);

    private final String name;
    private final Class<?> javaClass;
    private final ImmutableMap<String, StarlarkType> fields;
    private final boolean assignable;

    private ScriptType(String name, Class<?> javaClass, ImmutableMap<String, StarlarkType> fields, boolean assignable) {
        this.name = name;
        this.javaClass = javaClass;
        this.fields = fields;
        this.assignable = assignable;
    }

    @Override
    public StarlarkType getField(String field, TypeContext context) {
        StarlarkType type = fields.get(field);
        // Methods (headers.get(), ...) are typed from their annotations.
        return type != null ? type : context.getStarlarkBuiltinFieldType(javaClass, field);
    }

    /** Some fields are read-only; assigning one fails when the script runs. */
    @Override
    public boolean hasSetField() {
        return assignable;
    }

    @Override
    public String typeRepr() {
        return name;
    }

    private static final class HeadersType extends Types.AbstractMappingType {
        @Override
        public StarlarkType getKeyType() {
            return Types.STR;
        }

        @Override
        public StarlarkType getValueType() {
            return Types.STR;
        }

        @Override
        public boolean hasSetIndex() {
            return true;
        }

        @Override
        public StarlarkType getField(String field, TypeContext context) {
            return context.getStarlarkBuiltinFieldType(ScriptHeaders.class, field);
        }

        @Override
        public String typeRepr() {
            return "Headers";
        }
    }
}

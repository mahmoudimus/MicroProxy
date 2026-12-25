package org.microproxy.extras;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * The messages of {@code envoy.service.auth.v3.Authorization/Check}, as far as the filter uses them: it
 * writes a {@code CheckRequest} and reads a {@code CheckResponse}.
 *
 * <p>Reading follows protobuf's rules: fields may come in any order, unknown ones are skipped whatever
 * their wire type, the last of a repeated singular scalar counts, and the parts of a repeated
 * singular message are merged. Lengths are checked against what is there, and groups may nest {@value
 * #MAX_GROUPS} deep. What cannot be read is an {@link IOException}.
 *
 * <p>Header values are the bytes of the wire as {@code ISO_8859_1} text, as in the rest of the proxy; a
 * protobuf {@code string} is UTF-8.
 */
final class CheckMessages {

    /** The method's path. */
    static final String PATH = "/envoy.service.auth.v3.Authorization/Check";

    /** How deep unknown groups may nest. */
    private static final int MAX_GROUPS = 32;

    private CheckMessages() {}

    // ---------------------------------------------------------------------------------------
    // The request
    // ---------------------------------------------------------------------------------------

    /**
     * What the service is told of a request.
     *
     * @param path the path and query; empty for a {@code CONNECT}
     * @param host the server that the request reaches
     * @param requestedHost the one that it names, if that is another; else null
     * @param headers by lower-case name, the values of one name joined
     * @param size the body's length; -1 when it is not known
     * @param source the client's address, or null
     * @param destination the address the client connected to, or null
     */
    record Request(String id, String method, String path, String host, String requestedHost, String scheme, String protocol, long size,
            Map<String, String> headers, Instant time, InetSocketAddress source, InetSocketAddress destination) {}

    /** The {@code CheckRequest} for {@code r}. */
    static byte[] request(Request r) {
        Writer http = new Writer();
        http.text(1, r.id());
        http.text(2, r.method());
        r.headers().forEach((name, value) -> http.message(3, new Writer().text(1, name).text(2, value)));
        http.text(4, r.path());
        http.text(5, r.host());
        http.text(6, r.scheme());
        http.number(9, r.size());
        http.text(10, r.protocol());
        Writer time = new Writer().number(1, r.time().getEpochSecond()).number(2, r.time().getNano());
        Writer attributes = new Writer();
        if (r.source() != null) attributes.message(1, peer(r.source()));
        if (r.destination() != null) attributes.message(2, peer(r.destination()));
        attributes.message(4, new Writer().message(1, time).message(2, http));
        if (r.requestedHost() != null) {
            attributes.message(10, new Writer().text(1, "requested_host").text(2, r.requestedHost()));
        }
        return new Writer().message(1, attributes).bytes();
    }

    /** {@code Peer { address { socket_address { address, port_value } } }}. */
    private static Writer peer(InetSocketAddress address) {
        String host = address.getAddress() != null ? address.getAddress().getHostAddress() : address.getHostString();
        Writer socket = new Writer().text(2, host).number(3, address.getPort());
        return new Writer().message(1, new Writer().message(1, socket));
    }

    /** Writes a message's fields; one with its type's default value is left out. */
    private static final class Writer {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        Writer number(int field, long value) {
            if (value == 0) return this;
            varint(field << 3);
            varint(value);
            return this;
        }

        Writer text(int field, String value) {
            return value == null || value.isEmpty() ? this : lengthDelimited(field, utf8(value));
        }

        Writer message(int field, Writer message) {
            return lengthDelimited(field, message.bytes());
        }

        byte[] bytes() {
            return out.toByteArray();
        }

        private Writer lengthDelimited(int field, byte[] value) {
            varint(field << 3 | 2);
            varint(value.length);
            out.writeBytes(value);
            return this;
        }

        private void varint(long value) {
            while ((value & ~0x7fL) != 0) {
                out.write((int) (value & 0x7f | 0x80));
                value >>>= 7;
            }
            out.write((int) value);
        }
    }

    /**
     * The bytes {@code value} stands for, if they are UTF-8, which a protobuf {@code string} must be; else with a
     * {@code !} for each malformed part, as Envoy sends them.
     */
    private static byte[] utf8(String value) {
        byte[] raw = value.getBytes(StandardCharsets.ISO_8859_1);
        boolean ascii = true;
        for (byte b : raw) ascii &= b >= 0;
        if (ascii) return raw;
        try {
            StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw));
            return raw;
        } catch (CharacterCodingException e) {
            try {
                return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPLACE)
                        .replaceWith("!").decode(ByteBuffer.wrap(raw)).toString().getBytes(StandardCharsets.UTF_8);
            } catch (CharacterCodingException impossible) {
                throw new IllegalStateException(impossible);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // The response
    // ---------------------------------------------------------------------------------------

    /**
     * A header of an answer.
     *
     * @param append whether it is added to the values there, rather than taking their place
     */
    record Header(String name, String value, boolean append) {}

    /** What an answer says: which kind it is, and that kind's parts. */
    static final class Response {
        /** Whether there is a {@code status}. */
        boolean hasStatus;
        /** {@code status.code}: 0 allows. */
        long code;
        /** Which of {@code http_response} is there: 2 for a denial, 3 for an allowance, 5 for an error, 0 for none. */
        int kind;
        /** {@code denied_response.status.code}, 0 when it is not given. */
        long httpStatus;
        /** {@code headers} of the denial or the allowance. */
        final List<Header> headers = new ArrayList<>();
        /** {@code denied_response.body}. */
        byte[] body = new byte[0];
        /** {@code ok_response.headers_to_remove}. */
        final List<String> remove = new ArrayList<>();
        /** Whether {@code ok_response} asks for response headers or query parameters, which the filter does not change. */
        boolean unsupported;

        private void kind(int field) {
            if (kind == field) return;
            // (The members of a oneof replace each other.)
            kind = field;
            httpStatus = 0;
            headers.clear();
            body = new byte[0];
            remove.clear();
            unsupported = false;
        }
    }

    /** Reads a {@code CheckResponse}. */
    static Response response(byte[] message) throws IOException {
        Response r = new Response();
        Reader in = new Reader(message);
        while (in.next()) {
            switch (in.field) {
                case 1 -> {
                    Reader status = in.message();
                    if (status == null) break;
                    r.hasStatus = true;
                    while (status.next()) {
                        if (status.field == 1 && status.wire == 0) r.code = status.number;
                    }
                }
                case 2, 5 -> {
                    Reader denied = in.message();
                    if (denied == null) break;
                    r.kind(in.field);
                    denied(denied, r);
                }
                case 3 -> {
                    Reader ok = in.message();
                    if (ok == null) break;
                    r.kind(3);
                    allowed(ok, r);
                }
                default -> {
                    // dynamic_metadata, or a field of a later version
                }
            }
        }
        return r;
    }

    private static void denied(Reader in, Response r) throws IOException {
        while (in.next()) {
            Reader value = in.message();
            if (value == null) continue;
            switch (in.field) {
                case 1 -> {
                    while (value.next()) {
                        if (value.field == 1 && value.wire == 0) r.httpStatus = value.number;
                    }
                }
                case 2 -> r.headers.add(header(value));
                case 3 -> r.body = value.all();
                default -> {
                    // a field of a later version
                }
            }
        }
    }

    private static void allowed(Reader in, Response r) throws IOException {
        while (in.next()) {
            Reader value = in.message();
            if (value == null) continue;
            switch (in.field) {
                case 2 -> r.headers.add(header(value));
                case 5 -> r.remove.add(value.text());
                case 6, 7, 8 -> r.unsupported = true;
                default -> {
                    // dynamic_metadata, or a field of a later version
                }
            }
        }
    }

    /** A {@code HeaderValueOption}; as Envoy does here, its {@code append} counts and its {@code append_action} does not. */
    private static Header header(Reader in) throws IOException {
        String name = "";
        String value = "";
        String raw = "";
        boolean append = false;
        while (in.next()) {
            Reader part = in.message();
            if (part == null) continue;
            if (in.field == 1) {
                while (part.next()) {
                    Reader text = part.message();
                    if (text == null) continue;
                    switch (part.field) {
                        case 1 -> name = text.text();
                        case 2 -> value = text.text();
                        case 3 -> raw = text.text();
                        default -> {
                            // a field of a later version
                        }
                    }
                }
            } else if (in.field == 2) {
                // (A BoolValue without its field is false; one after another is merged into it.)
                while (part.next()) {
                    if (part.field == 1 && part.wire == 0) append = part.number != 0;
                }
            }
        }
        return new Header(name, value.isEmpty() ? raw : value, append);
    }

    /** Reads the fields of a message. */
    private static final class Reader {
        private final byte[] in;
        private final int end;
        private int at;

        /** The field that was read last: its number, wire type and, of wire type 0, value. */
        int field;
        int wire;
        long number;
        private int start;
        private int length;

        Reader(byte[] in) {
            this(in, 0, in.length);
        }

        private Reader(byte[] in, int start, int end) {
            this.in = in;
            this.at = start;
            this.end = end;
        }

        /** Reads the next field, if there is one. */
        boolean next() throws IOException {
            if (at == end) return false;
            tag();
            value(0);
            return true;
        }

        private void tag() throws IOException {
            long tag = varint();
            if (tag >>> 3 == 0 || tag >>> 32 != 0) throw malformed();
            field = (int) (tag >>> 3);
            wire = (int) (tag & 7);
        }

        private void value(int groups) throws IOException {
            switch (wire) {
                case 0 -> number = varint();
                case 1 -> skip(8);
                case 2 -> {
                    long n = varint();
                    start = at;
                    skip(n);
                    length = (int) n;
                }
                case 3 -> {
                    if (groups == MAX_GROUPS) throw malformed();
                    int group = field;
                    while (true) {
                        tag();
                        if (wire == 4) break;
                        value(groups + 1);
                    }
                    if (field != group) throw malformed();
                }
                case 5 -> skip(4);
                default -> throw malformed();
            }
        }

        /** The last field's length-delimited value; null if it is of another type, and so another field than is known. */
        Reader message() {
            return wire == 2 ? new Reader(in, start, start + length) : null;
        }

        /** All of this value. */
        byte[] all() {
            return Arrays.copyOfRange(in, at, end);
        }

        String text() {
            return new String(in, at, end - at, StandardCharsets.ISO_8859_1);
        }

        private void skip(long n) throws IOException {
            if (n < 0 || n > end - at) throw malformed();
            at += (int) n;
        }

        private long varint() throws IOException {
            long value = 0;
            for (int shift = 0; shift < 70; shift += 7) {
                if (at == end) throw malformed();
                byte b = in[at++];
                // (The tenth byte has room for one bit: more would be lost, and 0 could be left.)
                if (shift == 63 && b != 0 && b != 1) throw malformed();
                value |= (b & 0x7fL) << shift;
                if (b >= 0) return value;
            }
            throw malformed();
        }

        private static IOException malformed() {
            return new IOException("a malformed protobuf message");
        }
    }
}

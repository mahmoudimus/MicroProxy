package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.contentviews.ProtoField;
import org.microproxy.contentviews.ProtoMessage;
import org.microproxy.contentviews.ProtoValue;
import org.microproxy.contentviews.Protobuf;

/** The authorization messages against the proxy's other protobuf codec, and against what is no message. */
class CheckMessagesTest {

    private static byte[] hex(String s) {
        return HexFormat.of().parseHex(s.replace(" ", ""));
    }

    private static CheckMessages.Request request(String path, Map<String, String> headers, long size) throws IOException {
        return new CheckMessages.Request("id-1", "GET", path, "a.test", null, "https", "HTTP/2.0", size, headers,
                Instant.ofEpochSecond(1_700_000_000L, 5), new InetSocketAddress(InetAddress.getByName("10.1.2.3"), 4000),
                new InetSocketAddress(InetAddress.getByName("::1"), 443));
    }

    @Test
    void theRequestHasTheAttributesUnderTheirNumbers() throws Exception {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("authorization", "Bearer t");
        headers.put("x-empty", "");
        Map<Object, Object> attributes = Map.of(
                1, Map.of(1, Map.of(1, Map.of(2, "10.1.2.3", 3, 4000L))),
                2, Map.of(1, Map.of(1, Map.of(2, "0:0:0:0:0:0:0:1", 3, 443L))),
                4, Map.of(1, Map.of(1, 1_700_000_000L, 2, 5L),
                        2, Map.of(1, "id-1", 2, "GET", 3, List.of(Map.of(1, "authorization", 2, "Bearer t"), Map.of(1, "x-empty")),
                                4, "/a?b=1", 5, "a.test", 6, "https", 9, -1L, 10, "HTTP/2.0")));
        assertEquals(Map.of(1, attributes),
                Protobuf.decode(CheckMessages.request(request("/a?b=1", headers, -1))).toPlain());
    }

    @Test
    void textThatIsNoUtf8IsSentAsEnvoySendsIt() throws Exception {
        // The proxy holds header bytes as ISO 8859-1 text.
        String utf8 = new String("é€".getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
        byte[] good = CheckMessages.request(request("/", Map.of("a", utf8), 0));
        assertTrue(contains(good, "é€".getBytes(StandardCharsets.UTF_8)));
        byte[] bad = CheckMessages.request(request("/", Map.of("a", "xéy"), 0));
        assertTrue(contains(bad, "x!y".getBytes(StandardCharsets.UTF_8)));
    }

    private static boolean contains(byte[] in, byte[] part) {
        return HexFormat.of().formatHex(in).contains(HexFormat.of().formatHex(part));
    }

    @Test
    void unknownFieldsOfEveryTypeAreSkippedAnywhere() throws Exception {
        ProtoValue group = new ProtoValue.Group(new ProtoMessage(List.of(new ProtoField(7, new ProtoValue.Varint(1)),
                new ProtoField(8, new ProtoValue.Group(new ProtoMessage(List.of()))))));
        Map<Object, Object> message = new LinkedHashMap<>();
        for (int number : new int[] {100, 101, 102, 103, 104}) {
            message.put(number, switch (number) {
                case 100 -> new ProtoValue.Varint(-1);
                case 101 -> new ProtoValue.Fixed32(1);
                case 102 -> new ProtoValue.Fixed64(1);
                case 103 -> "text";
                default -> group;
            });
        }
        Map<Object, Object> status = new LinkedHashMap<>(message);
        status.put(1, 7L);
        Map<Object, Object> option = new LinkedHashMap<>(message);
        Map<Object, Object> value = new LinkedHashMap<>(message);
        value.put(1, "x-a");
        value.put(2, "1");
        option.put(1, value);
        Map<Object, Object> denied = new LinkedHashMap<>(message);
        Map<Object, Object> http = new LinkedHashMap<>(message);
        http.put(1, 401L);
        denied.put(1, http);
        denied.put(2, option);
        denied.put(3, "no");
        message.put(1, status);
        message.put(2, denied);
        CheckMessages.Response r = CheckMessages.response(Protobuf.encode(message));
        assertTrue(r.hasStatus);
        assertEquals(7, r.code);
        assertEquals(2, r.kind);
        assertEquals(401, r.httpStatus);
        assertEquals(List.of(new CheckMessages.Header("x-a", "1", false)), r.headers);
        assertArrayEquals("no".getBytes(StandardCharsets.UTF_8), r.body);
    }

    @Test
    void aKnownFieldOfAnotherTypeIsAnUnknownOne() throws Exception {
        // status: 7 (a varint), ok_response as fixed32, status.code as text
        CheckMessages.Response r = CheckMessages.response(hex("08 07 1d 00000000"));
        assertFalse(r.hasStatus);
        assertEquals(0, r.kind);
        assertEquals(0, CheckMessages.response(hex("0a 03 0a 01 37")).code);
    }

    @Test
    void theLastScalarCountsAndMessagesMerge() throws Exception {
        // status { code: 7 } status { code: 0 }, then status {}: the code stays
        assertEquals(0, CheckMessages.response(hex("0a02 0807 0a02 0800")).code);
        assertEquals(7, CheckMessages.response(hex("0a02 0807 0a00")).code);
        // A later member of the oneof replaces the earlier one, and nothing of it is left.
        ByteArrayOutputStream both = new ByteArrayOutputStream();
        both.writeBytes(GrpcAuthzPeer.deny(Map.of(1, Map.of(1, 401), 2, GrpcAuthzPeer.header("a", "1"), 3, "no")));
        both.writeBytes(GrpcAuthzPeer.allow(Map.of(5, "x-b")));
        CheckMessages.Response r = CheckMessages.response(both.toByteArray());
        assertEquals(3, r.kind);
        assertEquals(0, r.httpStatus);
        assertEquals(0, r.body.length);
        assertEquals(List.of(), r.headers);
        assertEquals(List.of("x-b"), r.remove);
        // The same member again adds to it.
        both.writeBytes(GrpcAuthzPeer.allow(Map.of(5, "x-c")));
        assertEquals(List.of("x-b", "x-c"), CheckMessages.response(both.toByteArray()).remove);
        both.writeBytes(GrpcAuthzPeer.deny(Map.of()));
        r = CheckMessages.response(both.toByteArray());
        assertEquals(2, r.kind);
        assertEquals(List.of(), r.remove);
    }

    @Test
    void aCodeThatWouldBeZeroIn32BitsIsNotZero() throws Exception {
        assertTrue(CheckMessages.response(hex("0a 06 08 8080808010")).code != 0);
        assertEquals(Long.MIN_VALUE, CheckMessages.response(hex("0a 0b 08 80808080808080808001")).code);
        assertEquals(-1, CheckMessages.response(hex("0a 0b 08 ffffffffffffffffff01")).code);
    }

    @Test
    void headersHaveTheirOptions() throws Exception {
        byte[] message = GrpcAuthzPeer.allow(Map.of(2, List.of(
                GrpcAuthzPeer.header("a", "1"), GrpcAuthzPeer.append("b", "2"),
                Map.of(1, Map.of(1, "c", 3, new byte[] {(byte) 0xe9, 0x31}), 2, Map.of()),
                Map.of(1, Map.of(1, "d", 2, "3"), 3, 2L),
                Map.of(1, Map.of(1, "f", 2, "5"), 2, List.of(Map.of(1, true), Map.of())), // the two are merged
                Map.of(1, Map.of(1, "g", 2, "6"), 2, List.of(Map.of(1, true), Map.of(1, new ProtoValue.Varint(0)))),
                Map.of(1, Map.of(1, "e", 2, "4"), 2, Map.of(1, new ProtoValue.Varint(0)))), 6, GrpcAuthzPeer.header("r", "1")));
        CheckMessages.Response r = CheckMessages.response(message);
        assertEquals(List.of(new CheckMessages.Header("a", "1", false), new CheckMessages.Header("b", "2", true),
                new CheckMessages.Header("c", "é1", false), new CheckMessages.Header("d", "3", false),
                new CheckMessages.Header("f", "5", true), new CheckMessages.Header("g", "6", false),
                new CheckMessages.Header("e", "4", false)), r.headers);
        assertTrue(r.unsupported);
        assertFalse(CheckMessages.response(GrpcAuthzPeer.allow(Map.of(3, Map.of(1, "metadata")))).unsupported);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "0a", "0a 05 08", // a length that is not there, or more than is
        "0a ffffffffffffffffff01", "0a ffffffff0f", // lengths beyond any array
        "08 ffffffffffffffffffffff01", // a varint of more than ten bytes
        "0a 0b 08 80808080808080808002", "08 ffffffffffffffffff02", "08 ffffffffffffffffff7f", // one of more than 64 bits
        "08 80", "00 01", "0c", "0e", "0f", // a varint cut short, field 0, the end of no group, no wire types
        "fa 0f 02 0a", // cut short
        "0d 000000", "09 00000000000000", // too few fixed bytes
        "13", "13 1c", "13 08", // a group that does not end, ends as another, or ends in the middle of a field
        "8080808080 01 00", // a tag of more than 32 bits
        "0a 02 0a 05", "12 02 0a 05", "1a 04 12 02 0a 05", "0a 01 08 0a 00" // within a known message
    })
    void whatIsNoMessageIsAnError(String message) {
        assertThrows(IOException.class, () -> CheckMessages.response(hex(message)));
    }

    @Test
    void groupsNestOnlySoDeep() throws Exception {
        byte[] nested = new byte[64];
        Arrays.fill(nested, 0, 32, (byte) 0x53);
        Arrays.fill(nested, 32, 64, (byte) 0x54);
        CheckMessages.response(nested);
        byte[] deeper = new byte[1 << 20];
        Arrays.fill(deeper, (byte) 0x53);
        assertThrows(IOException.class, () -> CheckMessages.response(deeper));
    }

    /** Whatever the bytes, there is an answer or an {@link IOException}. */
    @Test
    void noInputDoesAnythingElse() {
        Random random = new Random(255);
        byte[] valid = GrpcAuthzPeer.deny(Map.of(1, Map.of(1, 401), 2, List.of(GrpcAuthzPeer.append("a", "1")), 3, "no"));
        for (int i = 0; i < 200_000; i++) {
            byte[] message = valid.clone();
            if (i % 2 == 0) {
                random.nextBytes(message);
            } else {
                for (int k = random.nextInt(4); k >= 0; k--) message[random.nextInt(message.length)] = (byte) random.nextInt();
            }
            try {
                CheckMessages.response(Arrays.copyOf(message, random.nextInt(message.length + 1)));
            } catch (IOException e) {
                // not a message
            }
        }
    }
}

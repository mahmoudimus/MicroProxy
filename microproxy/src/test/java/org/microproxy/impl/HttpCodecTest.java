package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.DefaultHttpContent;
import org.microproxy.http.DefaultHttpResponse;
import org.microproxy.http.DefaultLastHttpContent;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.http.LastHttpContent;

class HttpCodecTest {

    private static final HttpCodec.Limits LIMITS = new HttpCodec.Limits(100, 200, 4);

    private static ByteReader reader(String s) {
        return new ByteReader(new ByteArrayInputStream(s.getBytes(StandardCharsets.ISO_8859_1)), 8);
    }

    @Test
    void parsesRequestHeadPreservingHeaderOrderAndCase() throws IOException {
        HttpRequest r = HttpCodec.readRequest(reader("\r\nGET http://a/b HTTP/1.1\r\nHost: a\r\nX-Foo:  bar \r\nx-foo: baz\r\n\r\n"), LIMITS);
        assertEquals(HttpMethod.GET, r.method());
        assertEquals("http://a/b", r.uri());
        assertEquals(HttpVersion.HTTP_1_1, r.protocolVersion());
        assertEquals(java.util.List.of("bar", "baz"), r.headers().getAll("X-FOO"));
        assertEquals("Host: a\r\nX-Foo: bar\r\nx-foo: baz\r\n", r.headers().toString());
    }

    @Test
    void cleanEofBeforeRequestIsNull() throws IOException {
        assertNull(HttpCodec.readRequest(reader(""), LIMITS));
    }

    @Test
    void rejectsMalformedRequests() {
        assertThrows(HttpParseException.class, () -> HttpCodec.readRequest(reader("GARBAGE\r\n\r\n"), LIMITS));
        assertThrows(HttpParseException.class, () -> HttpCodec.readRequest(reader("GET / HTTP/1.1\r\nBad Header: x\r\n\r\n"), LIMITS));
        assertThrows(HttpParseException.class, () -> HttpCodec.readRequest(reader("GET / HTTP/1.1\r\nA: b\r\n folded\r\n\r\n"), LIMITS));
        HttpParseException tooLong = assertThrows(HttpParseException.class,
                () -> HttpCodec.readRequest(reader("GET /" + "x".repeat(200) + " HTTP/1.1\r\n\r\n"), LIMITS));
        assertEquals(414, tooLong.status().code());
        HttpParseException tooBig = assertThrows(HttpParseException.class,
                () -> HttpCodec.readRequest(reader("GET / HTTP/1.1\r\nA: " + "x".repeat(300) + "\r\n\r\n"), LIMITS));
        assertEquals(431, tooBig.status().code());
        assertThrows(HttpParseException.class, () -> HttpCodec.readRequest(reader("GET / HTTP/2.0\r\n\r\n"), LIMITS));
    }

    @Test
    void parsesResponsesWithAndWithoutReason() throws IOException {
        HttpResponse r = HttpCodec.readResponse(reader("HTTP/1.0 404\r\nA:b\r\n folded\r\n\r\n"), LIMITS);
        assertEquals(404, r.status().code());
        assertEquals("b folded", r.headers().get("a"));
        assertEquals("Custom Thing", HttpCodec.readResponse(reader("HTTP/1.1 299 Custom Thing\r\n\r\n"), LIMITS)
                .status().reasonPhrase());
    }

    @Test
    void decodesChunkedBodyInLimitedPiecesWithTrailers() throws IOException {
        ByteReader in = reader("a;ext=1\r\n0123456789\r\n0\r\nX-T: 1\r\n\r\nNEXT");
        HttpCodec.BodyReader body = new HttpCodec.BodyReader(in, Framing.CHUNKED, LIMITS);
        StringBuilder data = new StringBuilder();
        HttpContent c;
        int pieces = 0;
        LastHttpContent last = null;
        while ((c = body.next()) != null) {
            pieces++;
            assertTrue(c.contentLength() <= 4);
            data.append(c.contentAsString());
            if (c instanceof LastHttpContent l) last = l;
        }
        assertEquals("0123456789", data.toString());
        assertEquals(4, pieces);
        assertEquals("1", last.trailingHeaders().get("x-t"));
        assertEquals("NEXT", new String(in.drainBuffered(), StandardCharsets.ISO_8859_1) + readRest(in));
    }

    private static String readRest(ByteReader in) throws IOException {
        byte[] buf = new byte[100];
        int n = in.read(buf, 0, 100);
        return n < 0 ? "" : new String(buf, 0, n, StandardCharsets.ISO_8859_1);
    }

    @Test
    void fixedLengthBodyFailsOnEarlyEof() throws IOException {
        HttpCodec.BodyReader body = new HttpCodec.BodyReader(reader("abc"), new Framing(Framing.Kind.LENGTH, 5), LIMITS);
        assertEquals("abc", body.next().contentAsString());
        assertThrows(EOFException.class, body::next);
    }

    @Test
    void framingRules() throws IOException {
        DefaultHttpResponse ok = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        assertEquals(Framing.UNTIL_CLOSE, Framing.forResponse(ok, HttpMethod.GET));
        assertEquals(Framing.NONE, Framing.forResponse(ok, HttpMethod.HEAD));
        assertEquals(Framing.NONE, Framing.forResponse(ok, HttpMethod.CONNECT));
        ok.headers().set("Content-Length", "3");
        assertEquals(3, Framing.forResponse(ok, HttpMethod.GET).length());
        ok.headers().set("Transfer-Encoding", "gzip, chunked");
        assertEquals(Framing.CHUNKED, Framing.forResponse(ok, HttpMethod.GET));
        assertNull(ok.headers().get("Content-Length"), "Content-Length must be dropped when chunked");
        assertEquals(Framing.NONE, Framing.forResponse(
                new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.NOT_MODIFIED), HttpMethod.GET));
    }

    @Test
    void writerRechunksAndFixesFullMessageLength() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        HttpCodec.HttpWriter writer = new HttpCodec.HttpWriter(out);
        DefaultHttpResponse head = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        head.headers().set("Transfer-Encoding", "chunked");
        writer.writeHead(head, true);
        writer.writeContent(new DefaultHttpContent("hello".getBytes(StandardCharsets.US_ASCII)));
        DefaultLastHttpContent last = new DefaultLastHttpContent();
        last.trailingHeaders().set("X-Sum", "1");
        writer.writeContent(last);
        assertEquals("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\n",
                out.toString(StandardCharsets.ISO_8859_1));

        out.reset();
        DefaultFullHttpResponse full = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, "abc");
        full.headers().set("Content-Length", "999");
        writer.writeHead(full, true);
        assertEquals("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", out.toString(StandardCharsets.ISO_8859_1));
    }

    @Test
    void aHeadCanWaitForTheBodyItIsSentWith() throws IOException {
        java.util.List<String> writes = new java.util.ArrayList<>();
        java.io.OutputStream socket = new java.io.OutputStream() {
            @Override
            public void write(int b) {
                writes.add(String.valueOf((char) b));
            }

            @Override
            public void write(byte[] b, int off, int len) {
                writes.add(new String(b, off, len, StandardCharsets.ISO_8859_1));
            }
        };
        HttpCodec.HttpWriter writer = new HttpCodec.HttpWriter(new PooledOutputStream(socket, new BufferPool(1024, 1)));
        DefaultHttpResponse head = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        head.headers().set("Content-Length", "3");

        writer.writeHead(head, true, false);
        assertTrue(writes.isEmpty(), "the head waits in the buffer");
        writer.writeData("abc".getBytes(StandardCharsets.US_ASCII), 0, 3);
        writer.flush();
        assertEquals(java.util.List.of("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"), writes,
                "head and body in one write");

        writes.clear();
        writer.writeHead(head, true);
        assertEquals(java.util.List.of("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n"), writes,
                "by default a bare head is flushed at once, for a body that may be slow to come");
    }

    @Test
    void hostAndPortParsing() {
        assertEquals(new HostAndPort("example.com", 443), HostAndPort.parse("example.com:443", 80));
        assertEquals(new HostAndPort("example.com", 80), HostAndPort.parse("example.com", 80));
        assertEquals(new HostAndPort("::1", 8443), HostAndPort.parse("[::1]:8443", 80));
        assertEquals("[::1]:8443", HostAndPort.parse("[::1]:8443", 80).toString());
        assertThrows(IllegalArgumentException.class, () -> HostAndPort.parse("host:99999", 80));
        assertThrows(IllegalArgumentException.class, () -> HostAndPort.parse("user@host:1", 80));
    }

    @Test
    void uriHelpers() {
        assertEquals("/path?q=1", ProxyUtils.stripHost("http://host:8080/path?q=1"));
        assertEquals("/", ProxyUtils.stripHost("https://host"));
        assertEquals("/?q", ProxyUtils.stripHost("http://host?q"));
        assertEquals("/#/admin", ProxyUtils.stripHost("http://host#/admin"));
        assertEquals("host", ProxyUtils.parseHostAndPort("http://u@host#@x/admin"));
        assertEquals("*", ProxyUtils.serverTarget(HttpMethod.OPTIONS, "https://host:1"));
        assertEquals("/", ProxyUtils.serverTarget(HttpMethod.OPTIONS, "http://host/"));
        assertEquals("/?q", ProxyUtils.serverTarget(HttpMethod.OPTIONS, "http://host?q"));
        assertEquals("/", ProxyUtils.serverTarget(HttpMethod.GET, "http://host"));
        assertEquals("/x", ProxyUtils.serverTarget(HttpMethod.OPTIONS, "/x"));
        assertEquals("/already", ProxyUtils.stripHost("/already"));
        assertEquals("host:8080", ProxyUtils.parseHostAndPort("http://user:pw@host:8080/x"));
        assertNull(ProxyUtils.parseHostAndPort("/relative"));
        assertInstanceOf(String.class, ProxyUtils.httpDate());
    }

    private static String chunkedBody(String sizeLine) throws IOException {
        HttpCodec.Limits limits = new HttpCodec.Limits(8192, 16384, 1 << 20);
        ByteReader in = reader("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + sizeLine + "\r\nhello\r\n0\r\n\r\n");
        HttpResponse head = HttpCodec.readResponse(in, limits);
        HttpCodec.BodyReader body = new HttpCodec.BodyReader(in, Framing.forResponse(head, HttpMethod.GET), limits);
        StringBuilder text = new StringBuilder();
        HttpContent c;
        while ((c = body.next()) != null) {
            text.append(new String(c.content(), StandardCharsets.ISO_8859_1));
            if (c instanceof LastHttpContent) break;
        }
        return text.toString();
    }

    @Test
    void chunkSizesAreHexDigitsOnly() throws IOException {
        assertEquals("hello", chunkedBody("5"));
        assertEquals("hello", chunkedBody("5;name=value"));
        assertEquals("hello", chunkedBody("5 \t; name"), "whitespace before an extension is allowed");
        assertEquals("hello", chunkedBody("05"));
        for (String bad : new String[] {"-5", "+5", " 5", "0x5", "5 5", "5 ", "", "g"}) {
            assertThrows(HttpParseException.class, () -> chunkedBody(bad), "chunk size '" + bad + "'");
        }
    }

    /** A head with {@code n} header fields (one per line, folded lines not counted as fields). */
    private static String fields(int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) sb.append("X-").append(i).append(": v\r\n");
        return sb.toString();
    }

    @Test
    void aRequestHeadMayHaveMaxHeadersCountFieldsAndNoMore() throws IOException {
        HttpCodec.Limits limits = new HttpCodec.Limits(8192, 16384, 1 << 20, 3);
        HttpRequest r = HttpCodec.readRequest(reader("GET / HTTP/1.1\r\n" + fields(3) + "\r\n"), limits);
        assertEquals(3, r.headers().size());
        HttpParseException tooMany = assertThrows(HttpParseException.class,
                () -> HttpCodec.readRequest(reader("GET / HTTP/1.1\r\n" + fields(4) + "\r\n"), limits));
        assertEquals(431, tooMany.status().code());
        assertEquals("http1.too_many_headers", tooMany.details());
        // Zero is no limit; repeated names count once each.
        HttpCodec.Limits none = new HttpCodec.Limits(8192, 16384, 1 << 20, 0);
        assertEquals(500, HttpCodec.readRequest(reader("GET / HTTP/1.1\r\n" + fields(500) + "\r\n"), none).headers().size());
        assertThrows(HttpParseException.class, () -> HttpCodec.readRequest(
                reader("GET / HTTP/1.1\r\nA: 1\r\nA: 2\r\nA: 3\r\nA: 4\r\n\r\n"), limits));
    }

    @Test
    void aResponseHeadOverMaxHeadersCountIsABadGateway() throws IOException {
        HttpCodec.Limits limits = new HttpCodec.Limits(8192, 16384, 1 << 20, 3);
        // A folded line continues its field: three fields.
        HttpResponse ok = HttpCodec.readResponse(reader("HTTP/1.1 200 OK\r\nA: 1\r\n 2\r\n" + fields(2) + "\r\n"), limits);
        assertEquals(3, ok.headers().size());
        HttpParseException tooMany = assertThrows(HttpParseException.class,
                () -> HttpCodec.readResponse(reader("HTTP/1.1 200 OK\r\n" + fields(4) + "\r\n"), limits));
        assertEquals(502, tooMany.status().code());
        assertNull(tooMany.details());
        // Trailers are not held to it.
        ByteReader in = reader("0\r\n" + fields(5) + "\r\n");
        HttpCodec.BodyReader body = new HttpCodec.BodyReader(in, Framing.CHUNKED, limits);
        assertInstanceOf(LastHttpContent.class, body.next());
    }

    @Test
    void theHeaderSizeLimitIsTheFieldLinesWithTheirLineEnds() throws IOException {
        // Two field lines of 10 bytes each, CRLF included: exactly 20 bytes passes, 21 does not.
        HttpCodec.Limits limits = new HttpCodec.Limits(8192, 20, 1 << 20, 0);
        assertEquals(2, HttpCodec.readRequest(reader("GET / HTTP/1.1\r\nA: 12345\r\nB: 12345\r\n\r\n"), limits)
                .headers().size());
        HttpParseException tooLarge = assertThrows(HttpParseException.class, () -> HttpCodec.readRequest(
                reader("GET / HTTP/1.1\r\nA: 12345\r\nB: 123456\r\n\r\n"), limits));
        assertEquals(431, tooLarge.status().code());
        assertEquals("http1.headers_too_large", tooLarge.details());
        // A single line over the limit is refused as it is read: the same answer and details.
        HttpParseException longLine = assertThrows(HttpParseException.class, () -> HttpCodec.readRequest(
                reader("GET / HTTP/1.1\r\nA: " + "x".repeat(40) + "\r\n\r\n"), limits));
        assertEquals(431, longLine.status().code());
        assertEquals("http1.headers_too_large", longLine.details());
    }

    @Test
    void pseudoHeaderFieldsAreNotCounted() {
        java.util.List<String> names = java.util.List.of(":method", ":path", ":scheme", ":authority", "a", "b");
        assertTrue(!HttpCodec.tooManyFields(names, n -> n, 2));
        assertTrue(HttpCodec.tooManyFields(names, n -> n, 1));
        assertTrue(!HttpCodec.tooManyFields(names, n -> n, 0), "zero is no limit");
    }
}

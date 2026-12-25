package org.microproxy.impl;

import java.io.EOFException;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.function.Function;
import org.microproxy.http.DefaultHttpContent;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.DefaultHttpResponse;
import org.microproxy.http.DefaultLastHttpContent;
import org.microproxy.http.FullHttpMessage;
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMessage;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpUtil;
import org.microproxy.http.HttpVersion;
import org.microproxy.http.LastHttpContent;

/** Blocking HTTP/1.x parsing and serialization. */
final class HttpCodec {

    private HttpCodec() {}

    /**
     * Limits applied while parsing: the longest start line, the largest header section (its field
     * lines and their line ends), the largest body piece handed on, and the most header fields a
     * head may have ({@code max_headers_count}; zero for no limit).
     */
    // @value-candidate: becomes a value class in the valhalla build profile
    record Limits(int maxInitialLineLength, int maxHeaderSize, int maxChunkSize, int maxHeadersCount) {

        /** Limits without a header count limit. */
        Limits(int maxInitialLineLength, int maxHeaderSize, int maxChunkSize) {
            this(maxInitialLineLength, maxHeaderSize, maxChunkSize, 0);
        }

        /** The room a whole head has, start line and fields: more than an {@code int} holds for the largest limits. */
        long maxHeadSize() {
            return (long) maxHeaderSize + maxInitialLineLength;
        }
    }

    /** The access log's details for a request head with too many fields, by HTTP major version. */
    static String tooManyHeadersDetails(int majorVersion) {
        return "http" + majorVersion + ".too_many_headers";
    }

    /** The access log's details for a request head over the size limit, by HTTP major version. */
    static String headersTooLargeDetails(int majorVersion) {
        return "http" + majorVersion + ".headers_too_large";
    }

    /**
     * Whether an HTTP/2 or HTTP/3 field section has more than {@code max} fields, not counting its
     * pseudo-header fields ({@code :method}, {@code :status}, ...), so that {@code max_headers_count}
     * means the same as for HTTP/1; never with {@code max} zero, no limit.
     */
    static <F> boolean tooManyFields(Iterable<F> fields, Function<F, String> name, int max) {
        if (max <= 0) return false;
        int n = 0;
        for (F field : fields) {
            if (!name.apply(field).startsWith(":") && ++n > max) return true;
        }
        return false;
    }

    /**
     * Reads a request head.
     *
     * @return the request, or {@code null} if the connection closed cleanly before a request
     */
    static HttpRequest readRequest(ByteReader in, Limits limits) throws IOException {
        in.beginRequestHead();
        try {
            HttpRequest request = readRequestHead(in, limits);
            in.checkRequestHeadDeadline();
            return request;
        } finally {
            in.endRequestHead();
        }
    }

    private static HttpRequest readRequestHead(ByteReader in, Limits limits) throws IOException {
        int first = in.peek();
        if (first < 0) return null;
        if (!isRequestStart(first)) {
            // Not HTTP: a TLS ClientHello (0x16), say. Fail now rather than wait for a line feed
            // that may never come while the peer waits for an answer.
            throw new HttpParseException("malformed request line");
        }
        String line;
        int emptyLines = 0;
        do {
            line = in.readLine(limits.maxInitialLineLength(), HttpResponseStatus.valueOf(414));
            if (line == null) return null;
            // RFC 9112 2.2: ignore at least one empty line before the request-line.
        } while (line.isEmpty() && ++emptyLines < 8);
        int sp1 = line.indexOf(' ');
        int sp2 = line.lastIndexOf(' ');
        if (sp1 <= 0 || sp2 <= sp1 + 1 || sp2 == line.length() - 1) {
            throw new HttpParseException("malformed request line");
        }
        HttpMethod method;
        HttpVersion version;
        try {
            method = HttpMethod.valueOf(line.substring(0, sp1));
            version = HttpVersion.valueOf(line.substring(sp2 + 1));
        } catch (IllegalArgumentException e) {
            throw new HttpParseException("malformed request line");
        }
        if (version.majorVersion() != 1) {
            throw new HttpParseException(HttpResponseStatus.valueOf(505), "unsupported version");
        }
        String uri = line.substring(sp1 + 1, sp2);
        in.head(line.length(), 0);
        HttpHeaders headers = readHeaders(in, limits.maxHeaderSize(), limits.maxHeadersCount(), false);
        try {
            return new DefaultHttpRequest(version, method, uri, headers);
        } catch (IllegalArgumentException e) {
            throw new HttpParseException("malformed request-target");
        }
    }

    /** Whether a request may start with {@code b}: a method token character, or an empty line. */
    private static boolean isRequestStart(int b) {
        return b == '\r' || b == '\n' || (b > 0x20 && b < 0x7f && "\"(),/:;<=>?@[\\]{}".indexOf(b) < 0);
    }

    /**
     * Reads a response head.
     *
     * @return the response, or {@code null} if the connection closed before a response
     */
    static HttpResponse readResponse(ByteReader in, Limits limits) throws IOException {
        String line = in.readLine(limits.maxInitialLineLength(), HttpResponseStatus.BAD_GATEWAY);
        if (line == null) return null;
        // status-line = HTTP-version SP status-code SP [ reason-phrase ]
        if (line.length() < 12 || line.charAt(8) != ' ') {
            throw new HttpParseException(HttpResponseStatus.BAD_GATEWAY, "malformed status line");
        }
        HttpVersion version;
        int code;
        try {
            version = HttpVersion.valueOf(line.substring(0, 8));
            String codeText = line.substring(9, 12);
            for (int i = 0; i < 3; i++) {
                if (!Character.isDigit(codeText.charAt(i))) throw new NumberFormatException();
            }
            code = Integer.parseInt(codeText);
            if (code < 100) throw new NumberFormatException();
        } catch (IllegalArgumentException e) {
            throw new HttpParseException(HttpResponseStatus.BAD_GATEWAY, "malformed status line");
        }
        String reason = line.length() > 13 ? line.substring(13) : "";
        HttpHeaders headers = readHeaders(in, limits.maxHeaderSize(), limits.maxHeadersCount(), true);
        return new DefaultHttpResponse(version, HttpResponseStatus.valueOf(code, reason), headers);
    }

    /** Reads header fields up to and including the empty line, without a limit on their number. */
    static HttpHeaders readHeaders(ByteReader in, int maxSize, boolean lenient) throws IOException {
        return readHeaders(in, maxSize, 0, lenient);
    }

    /**
     * Reads header fields up to and including the empty line: at most {@code maxSize} bytes of
     * field lines (line ends included) and at most {@code maxCount} fields (zero for no limit). A
     * request ({@code lenient} false) over either limit fails with {@code 431}, a response with
     * {@code 502}.
     */
    static HttpHeaders readHeaders(ByteReader in, int maxSize, int maxCount, boolean lenient) throws IOException {
        HttpHeaders headers = new HttpHeaders();
        HttpResponseStatus tooLarge =
                lenient ? HttpResponseStatus.BAD_GATEWAY : HttpResponseStatus.REQUEST_HEADER_FIELDS_TOO_LARGE;
        HttpResponseStatus malformed = lenient ? HttpResponseStatus.BAD_GATEWAY : HttpResponseStatus.BAD_REQUEST;
        String tooLargeDetails = lenient ? null : headersTooLargeDetails(1);
        long total = 0;
        long before = in.headBytes();
        int count = 0;
        String pendingName = null;
        String pendingValue = null;
        while (true) {
            String line;
            try {
                line = in.readLine((int) Math.max(0, maxSize - total), tooLarge);
            } catch (HttpParseException e) {
                if (tooLargeDetails == null || e.status() != tooLarge) throw e;
                throw new HttpParseException(tooLarge, e.getMessage(), tooLargeDetails);
            }
            if (line == null) {
                throw new EOFException("connection closed in headers");
            }
            total += line.length() + 2;
            if (total > maxSize + 2L) {
                throw new HttpParseException(tooLarge, "headers too large", tooLargeDetails);
            }
            in.head(before + total, 0);
            if (line.isEmpty()) {
                break;
            }
            char first = line.charAt(0);
            if (first == ' ' || first == '\t') {
                // obs-fold: rejected in requests (RFC 9112 5.2), unfolded in responses.
                if (!lenient || pendingName == null) {
                    throw new HttpParseException(malformed, "obsolete line folding");
                }
                pendingValue = pendingValue + ' ' + HttpHeaders.trimOws(line);
                continue;
            }
            if (pendingName != null) {
                addHeader(headers, pendingName, pendingValue, malformed);
            }
            if (maxCount > 0 && ++count > maxCount) {
                // Envoy's max_headers_count: refused before the rest of the head is read.
                throw lenient
                        ? new HttpParseException(HttpResponseStatus.BAD_GATEWAY, "more than " + maxCount + " header fields")
                        : new HttpParseException(HttpResponseStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                                "more than " + maxCount + " header fields", tooManyHeadersDetails(1));
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                throw new HttpParseException(malformed, "malformed header line");
            }
            pendingName = line.substring(0, colon);
            int from = colon + 1;
            int to = line.length();
            while (from < to && isOws(line.charAt(from))) from++;
            while (to > from && isOws(line.charAt(to - 1))) to--;
            pendingValue = line.substring(from, to);
        }
        if (pendingName != null) {
            addHeader(headers, pendingName, pendingValue, malformed);
        }
        return headers;
    }

    private static boolean isOws(char c) {
        return HttpHeaders.isOws(c);
    }

    private static void addHeader(
            HttpHeaders headers, String name, String value, HttpResponseStatus malformed)
            throws HttpParseException {
        try {
            headers.add(name, value);
        } catch (IllegalArgumentException e) {
            // Includes whitespace between the field name and colon (RFC 9112 5.1).
            throw new HttpParseException(malformed, "invalid header field: " + name);
        }
    }

    /** Pulls a message body off the wire in pieces of at most {@code maxChunkSize} bytes. */
    static final class BodyReader implements MessageBody {

        private final ByteReader in;
        private final Framing framing;
        private final Limits limits;
        private long remaining;
        private boolean done;
        private long chunkRemaining = -1;

        BodyReader(ByteReader in, Framing framing, Limits limits) {
            this.in = in;
            this.framing = framing;
            this.limits = limits;
            this.remaining = framing.length();
        }

        @Override
        public boolean hasBody() {
            return framing.hasBody();
        }

        @Override
        public long declaredLength() {
            return framing.kind() == Framing.Kind.LENGTH ? framing.length() : -1;
        }

        @Override
        public boolean isDone() {
            return done;
        }

        /**
         * Returns the next body piece, ending with a {@link LastHttpContent}; {@code null} once the
         * last piece has been returned.
         */
        @Override
        public HttpContent next() throws IOException {
            if (done) return null;
            return switch (framing.kind()) {
                case NONE -> finish(new DefaultLastHttpContent());
                case LENGTH -> nextFixed();
                case CHUNKED -> nextChunked();
                case UNTIL_CLOSE -> nextUntilClose();
            };
        }

        private HttpContent finish(LastHttpContent last) {
            done = true;
            return last;
        }

        private HttpContent nextFixed() throws IOException {
            if (remaining == 0) return finish(new DefaultLastHttpContent());
            byte[] data = readSome((int) Math.min(remaining, limits.maxChunkSize()));
            if (data == null) {
                throw new EOFException("connection closed before end of body");
            }
            remaining -= data.length;
            return remaining == 0 ? finish(new DefaultLastHttpContent(data)) : new DefaultHttpContent(data);
        }

        private HttpContent nextUntilClose() throws IOException {
            byte[] data = readSome(limits.maxChunkSize());
            return data == null ? finish(new DefaultLastHttpContent()) : new DefaultHttpContent(data);
        }

        private HttpContent nextChunked() throws IOException {
            if (chunkRemaining <= 0) {
                if (chunkRemaining == 0) {
                    String crlf = in.readLine(2, HttpResponseStatus.BAD_REQUEST);
                    if (crlf == null || !crlf.isEmpty()) {
                        throw new HttpParseException("missing CRLF after chunk data");
                    }
                }
                String sizeLine = in.readLine(1024, HttpResponseStatus.BAD_REQUEST);
                if (sizeLine == null) {
                    throw new EOFException("connection closed before last chunk");
                }
                long size = parseChunkSize(sizeLine);
                if (size == 0) {
                    HttpHeaders trailers = readHeaders(in, limits.maxHeaderSize(), true);
                    return finish(new DefaultLastHttpContent(new byte[0], trailers));
                }
                chunkRemaining = size;
            }
            byte[] data = readSome((int) Math.min(chunkRemaining, limits.maxChunkSize()));
            if (data == null) {
                throw new EOFException("connection closed mid-chunk");
            }
            chunkRemaining -= data.length;
            return new DefaultHttpContent(data);
        }

        private HttpHeaders trailers = new HttpHeaders();

        /**
         * Reads body data (without framing) into {@code dst}: the fast path for relaying bodies no
         * filter inspects. Returns -1 once the body is complete; {@link #trailers()} are then
         * available. Do not mix with {@link #next()} on the same body.
         */
        @Override
        public int read(byte[] dst, int off, int len) throws IOException {
            if (done) return -1;
            return switch (framing.kind()) {
                case NONE -> {
                    done = true;
                    yield -1;
                }
                case LENGTH -> {
                    if (remaining == 0) {
                        done = true;
                        yield -1;
                    }
                    int n = in.readBody(dst, off, (int) Math.min(len, remaining));
                    if (n < 0) throw new EOFException("connection closed before end of body");
                    remaining -= n;
                    if (remaining == 0) done = true;
                    yield n;
                }
                case UNTIL_CLOSE -> {
                    int n = in.readBody(dst, off, len);
                    if (n < 0) done = true;
                    yield n;
                }
                case CHUNKED -> {
                    if (chunkRemaining <= 0 && !nextChunk()) yield -1;
                    int n = in.readBody(dst, off, (int) Math.min(len, chunkRemaining));
                    if (n < 0) throw new EOFException("connection closed mid-chunk");
                    chunkRemaining -= n;
                    yield n;
                }
            };
        }

        /** Reads up to the data of the next chunk; false, with the trailers read, if that was the last one. */
        private boolean nextChunk() throws IOException {
            in.awaitInput();
            if (chunkRemaining == 0) {
                String crlf = in.readLine(2, HttpResponseStatus.BAD_REQUEST);
                if (crlf == null || !crlf.isEmpty()) {
                    throw new HttpParseException("missing CRLF after chunk data");
                }
                chunkRemaining = -1;
                in.awaitInput();
            }
            String sizeLine = in.readLine(1024, HttpResponseStatus.BAD_REQUEST);
            if (sizeLine == null) throw new EOFException("connection closed before last chunk");
            long size = parseChunkSize(sizeLine);
            if (size == 0) {
                trailers = readHeaders(in, limits.maxHeaderSize(), true);
                done = true;
                return false;
            }
            chunkRemaining = size;
            return true;
        }

        @Override
        public void awaitInput() throws IOException {
            if (done) return;
            switch (framing.kind()) {
                case NONE -> { }
                case LENGTH -> {
                    if (remaining > 0) in.awaitInput();
                }
                case UNTIL_CLOSE -> in.awaitInput();
                case CHUNKED -> {
                    if (chunkRemaining > 0 || nextChunk()) in.awaitInput();
                }
            }
        }

        /** The trailer fields of a chunked body, once {@link #read} has returned -1. */
        @Override
        public HttpHeaders trailers() {
            return trailers;
        }

        /** Whether more input of this body is already buffered, so a flush can wait. */
        @Override
        public boolean hasBufferedInput() {
            return switch (framing.kind()) {
                case NONE -> false;
                case LENGTH -> remaining > 0 && in.buffered() > 0;
                case UNTIL_CLOSE -> !done && in.buffered() > 0;
                case CHUNKED -> !done && (chunkRemaining > 0 ? in.buffered() > 0
                        : chunkRemaining == 0 ? in.hasBufferedAfterChunkCrlf()
                        : in.hasBufferedChunkStart());
            };
        }

        /**
         * {@code chunk-size [BWS ";" ...]} (RFC 9112 section 7.1): hex digits only. A sign or
         * leading whitespace is rejected, since parsers that disagree on it enable smuggling.
         */
        private static long parseChunkSize(String line) throws HttpParseException {
            int semi = line.indexOf(';');
            int end = semi >= 0 ? semi : line.length();
            if (semi >= 0) {
                // RFC 9112 section 7.1.1: only BWS (SP / HTAB) is permitted before ';'.
                while (end > 0 && (line.charAt(end - 1) == ' ' || line.charAt(end - 1) == '\t')) end--;
            }
            String hex = line.substring(0, end);
            if (hex.isEmpty() || hex.length() > 15) {
                throw new HttpParseException("invalid chunk size");
            }
            for (int i = 0; i < hex.length(); i++) {
                if (!HexFormat.isHexDigit(hex.charAt(i))) {
                    throw new HttpParseException("invalid chunk size");
                }
            }
            return HexFormat.fromHexDigitsToLong(hex);
        }

        private byte[] readSome(int max) throws IOException {
            in.awaitInput();
            byte[] tmp = new byte[max];
            int n = in.readBody(tmp, 0, max);
            if (n < 0) return null;
            return n == max ? tmp : Arrays.copyOf(tmp, n);
        }
    }

    /**
     * Gives {@code request} one framing, right for its body: none but {@code Transfer-Encoding} when it
     * is chunked, else, when the body is its own, that body's {@code Content-Length}. With {@code
     * http1}, one is added where it is missing (not for no body); HTTP/2 and HTTP/3 need none, so only
     * one that is there is corrected.
     */
    static void frame(HttpRequest request, boolean http1) {
        HttpHeaders headers = request.headers();
        if (HttpUtil.isTransferEncodingChunked(request)) {
            headers.remove(HttpHeaderNames.CONTENT_LENGTH);
        } else if (request instanceof FullHttpRequest full
                && (http1 && full.content().length > 0 || headers.contains(HttpHeaderNames.CONTENT_LENGTH))) {
            HttpUtil.setContentLength(request, full.content().length);
        }
    }

    /** Serializes messages, applying chunked framing when the message head asks for it. */
    static final class HttpWriter {

        private static final byte[] CRLF = {'\r', '\n'};

        private final OutputStream out;
        private boolean chunked;
        private boolean bodyAllowed = true;
        /** Whether a chunked body's trailers are written; when not, it ends with the last chunk alone. */
        private boolean trailers = true;

        HttpWriter(OutputStream out) {
            this.out = out;
        }

        /**
         * Writes a message head; a {@link FullHttpMessage} is written completely, with its {@code
         * Content-Length} corrected to the actual body size.
         *
         * @param bodyAllowed false for messages that never carry a body on the wire (responses to
         *     HEAD, 1xx/204/304, CONNECT 2xx)
         */
        void writeHead(HttpMessage message, boolean bodyAllowed) throws IOException {
            writeHead(message, bodyAllowed, true);
        }

        /**
         * Writes a message head as {@link #writeHead(HttpMessage, boolean)} does; with {@code
         * flush} false, a bare head stays in the output buffer for the body that follows it, which
         * the caller flushes.
         */
        void writeHead(HttpMessage message, boolean bodyAllowed, boolean flush) throws IOException {
            this.bodyAllowed = bodyAllowed;
            this.chunked = bodyAllowed && HttpUtil.isTransferEncodingChunked(message);
            if (message instanceof FullHttpMessage full && bodyAllowed && !chunked) {
                boolean isRequest = message instanceof FullHttpRequest;
                if (!isRequest || StoredResponse.body(full).length > 0 || message.headers().contains(HttpHeaderNames.CONTENT_LENGTH)) {
                    HttpUtil.setContentLength(message, StoredResponse.body(full).length);
                }
            }
            // Written straight into the (pooled) output buffer, without building a string.
            switch (message) {
                case HttpRequest req -> {
                    writeLatin1(req.method().name());
                    out.write(' ');
                    writeLatin1(req.uri());
                    out.write(' ');
                    writeLatin1(req.protocolVersion().text());
                }
                case HttpResponse res -> {
                    writeLatin1(res.protocolVersion().text());
                    out.write(' ');
                    writeDecimal(res.status().code());
                    out.write(' ');
                    writeLatin1(res.status().reasonPhrase());
                }
            }
            out.write(CRLF);
            HttpHeaders headers = message.headers();
            for (int i = 0; i < headers.size(); i++) {
                writeLatin1(headers.nameAt(i));
                out.write(':');
                out.write(' ');
                writeLatin1(headers.valueAt(i));
                out.write(CRLF);
            }
            out.write(CRLF);
            if (message instanceof FullHttpMessage full) {
                writeContent(full);
            } else if (flush) {
                out.flush();
            }
        }

        /** Writes {@code s} as ISO-8859-1, as {@link String#getBytes} would, without allocating. */
        private void writeLatin1(String s) throws IOException {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                out.write(c <= 0xFF ? c : '?');
            }
        }

        private void writeDecimal(int n) throws IOException {
            if (n >= 10) writeDecimal(n / 10);
            out.write('0' + n % 10);
        }

        /** Whether the trailers of the bodies written from now on are written, or left out. */
        void trailers(boolean write) {
            trailers = write;
        }

        /** Writes a body piece. */
        void writeContent(HttpContent content) throws IOException {
            byte[] data = content instanceof FullHttpMessage full ? StoredResponse.body(full) : content.content();
            if (bodyAllowed) {
                if (chunked) {
                    if (data.length > 0) {
                        out.write(Integer.toHexString(data.length).getBytes(StandardCharsets.ISO_8859_1));
                        out.write(CRLF);
                        out.write(data);
                        out.write(CRLF);
                    }
                    if (content instanceof LastHttpContent last) {
                        StringBuilder sb = new StringBuilder("0\r\n");
                        if (trailers) appendHeaders(sb, last.trailingHeaders());
                        sb.append("\r\n");
                        out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
                    }
                } else if (data.length > 0) {
                    out.write(data);
                }
            }
            out.flush();
        }

        /** Writes body data, framing it as a chunk when the head asked for chunked coding. */
        void writeData(byte[] data, int off, int len) throws IOException {
            if (!bodyAllowed || len == 0) return;
            if (chunked) {
                out.write(Integer.toHexString(len).getBytes(StandardCharsets.ISO_8859_1));
                out.write(CRLF);
                out.write(data, off, len);
                out.write(CRLF);
            } else {
                out.write(data, off, len);
            }
        }

        /** Ends the body (the last chunk and trailers, when chunked) and flushes. */
        void writeEnd(HttpHeaders trailers) throws IOException {
            if (bodyAllowed && chunked) {
                StringBuilder sb = new StringBuilder("0\r\n");
                if (this.trailers && trailers != null) appendHeaders(sb, trailers);
                sb.append("\r\n");
                out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
            }
            out.flush();
        }

        void flush() throws IOException {
            out.flush();
        }

        private static void appendHeaders(StringBuilder sb, HttpHeaders headers) {
            for (Map.Entry<String, String> e : headers) {
                sb.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
            }
        }
    }
}

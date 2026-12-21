package org.microproxy.impl;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpResponseStatus;

/**
 * The HTTP/1.1 upgrade that opens a reverse tunnel (issue #94): an agent dials the relay and sends
 *
 * <pre>
 * GET /.well-known/microproxy-tunnel HTTP/1.1
 * Host: relay.example.com
 * Connection: Upgrade
 * Upgrade: microproxy-tunnel/1
 * Authorization: Bearer &lt;token&gt;
 * MicroProxy-Backend: notebooks
 * MicroProxy-Agent-Instance: notebooks-7f9c (optional)
 * </pre>
 *
 * and the relay answers {@code 101 Switching Protocols}, after which the same connection carries
 * HTTP/2 with the roles swapped (the relay is the client).
 *
 * <p>Both heads are read one byte at a time from the stream, never through a buffering reader, so
 * the first HTTP/2 byte after the head stays in the stream for the HTTP/2 codec. A head is bounded
 * by a byte limit that is checked before each read: at most that many bytes are consumed.
 *
 * <p>Requests are parsed strictly: CR and LF only as a CRLF line end, no other control characters
 * but HTAB, no obsolete line folding, no body. Validation failures are {@link HttpParseException}s
 * whose status is the refusal to send ({@link #writeRefusal}) and whose message is fixed text, so
 * neither a log line nor a refusal ever repeats what the peer sent, its token included.
 *
 * <p>This class checks the shape of the handshake only; whether the credentials are good is for
 * the relay's authenticator to decide.
 */
final class TunnelHandshake {

    /** The default upgrade path, a well-known URI (RFC 8615) that routing never sends to a backend. */
    static final String PATH = "/.well-known/microproxy-tunnel";

    /** The protocol named in {@code Upgrade}: version 1 of the tunnel, reversed HTTP/2. */
    static final String UPGRADE_TOKEN = "microproxy-tunnel/1";

    /**
     * The {@code :protocol} of an agent that asks over HTTP/2, with an extended {@code CONNECT}
     * (RFC 8441): {@link #UPGRADE_TOKEN}'s name, whose version goes in {@link #VERSION_HEADER}
     * ({@code :protocol} is a token, which has no {@code /}).
     */
    static final String PROTOCOL = "microproxy-tunnel";

    /** The {@code WWW-Authenticate} of a {@code 401}. */
    static final String CHALLENGE = "Bearer realm=\"microproxy-tunnel\"";

    /** The field of an extended {@code CONNECT} that says the tunnel's version. */
    static final String VERSION_HEADER = "MicroProxy-Tunnel-Version";

    /** The version of the tunnel, in {@link #VERSION_HEADER}: that of {@link #UPGRADE_TOKEN}. */
    static final String VERSION = "1";

    /** The request header that names the backend the agent serves. */
    static final String BACKEND_HEADER = "MicroProxy-Backend";

    /** The header the relay sets from the authenticated user, on streams sent down the tunnel. */
    static final String USER_HEADER = "MicroProxy-User";

    /** The optional request header that names the agent's instance ({@link org.microproxy.AgentOptions#instance()}). */
    static final String INSTANCE_HEADER = org.microproxy.AgentOptions.INSTANCE_HEADER;

    private static final String AUTHORIZATION = "Authorization";

    /** A head limit for callers without one of their own; the request above is about 200 bytes. */
    static final int MAX_HEAD_BYTES = 8192;

    /** Backend names: a DNS label in lower case, so a name can also be a host's first label. */
    private static final Pattern BACKEND_NAME = Pattern.compile("[a-z0-9][a-z0-9-]{0,62}");

    /** RFC 9110 section 11.2 {@code token68}, the form of a bearer token (RFC 6750 section 2.1). */
    private static final Pattern TOKEN68 = Pattern.compile("[A-Za-z0-9._~+/-]+=*");

    private static final HttpResponseStatus UPGRADE_REQUIRED = HttpResponseStatus.valueOf(426, "Upgrade Required");

    private TunnelHandshake() {}

    /**
     * A validated upgrade request.
     *
     * @param host the {@code Host} header, as sent
     * @param backend the backend the agent says it serves, a valid backend name
     * @param headers every header of the request, in order
     */
    record Head(String host, String backend, HttpHeaders headers) {

        /**
         * {@return the agent's instance ({@link #INSTANCE_HEADER}), a valid one ({@link
         * org.microproxy.AgentOptions#isInstance}), or null when the agent named none}
         */
        String instance() {
            return headers.get(INSTANCE_HEADER);
        }

        /**
         * The token of an {@code Authorization: Bearer} header, or null without one. A header in
         * another scheme or of another form also gives null: the relay then answers 401.
         */
        String bearerToken() {
            String value = headers.get(AUTHORIZATION);
            if (value == null) return null;
            int space = value.indexOf(' ');
            if (space < 0 || !value.substring(0, space).equalsIgnoreCase("Bearer")) return null;
            String token = value.substring(space + 1).stripLeading();
            return TOKEN68.matcher(token).matches() ? token : null;
        }

        /**
         * The host, backend and headers with the value of every {@code Authorization} and {@code
         * Proxy-Authorization} replaced by {@code <redacted>}, so logging a head never logs a token.
         */
        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder("Head[host=").append(host)
                    .append(", backend=").append(backend).append(", headers=");
            for (int i = 0; i < headers.size(); i++) {
                String name = headers.nameAt(i);
                boolean secret = name.equalsIgnoreCase(AUTHORIZATION)
                        || name.equalsIgnoreCase(HttpHeaderNames.PROXY_AUTHORIZATION);
                sb.append(name).append(": ").append(secret ? "<redacted>" : headers.valueAt(i)).append("\r\n");
            }
            return sb.append(']').toString();
        }
    }

    /** The relay answered the upgrade with something other than {@code 101}. */
    static final class RefusedException extends IOException {
        private static final long serialVersionUID = 1L;

        private final int status;

        RefusedException(int status) {
            super("tunnel upgrade refused with status " + status);
            this.status = status;
        }

        /** The status the relay answered with. */
        int status() {
            return status;
        }
    }

    /** Whether {@code name} is a valid backend name: a lower-case DNS label of 1 to 63 characters. */
    static boolean isBackendName(String name) {
        return name != null && BACKEND_NAME.matcher(name).matches();
    }

    /**
     * Writes the agent's upgrade request and flushes it.
     *
     * @param out the connection to the relay
     * @param host the {@code Host} header: the relay's host, with a port if not the default
     * @param path the upgrade path, usually {@link #PATH}
     * @param backend the backend this agent serves; must satisfy {@link #isBackendName}
     * @param token the bearer token, or null to send no {@code Authorization} (a client certificate
     *     or another authenticator vouches for the agent)
     * @throws IllegalArgumentException if a field could not be sent as given
     */
    static void writeRequest(OutputStream out, String host, String path, String backend, String token)
            throws IOException {
        writeRequest(out, host, path, backend, token, null);
    }

    /**
     * Writes the agent's upgrade request, naming its instance, and flushes it.
     *
     * @param instance the agent's instance ({@link #INSTANCE_HEADER}), or null to name none; must
     *     satisfy {@link org.microproxy.AgentOptions#isInstance}
     * @throws IllegalArgumentException if a field could not be sent as given
     * @see #writeRequest(OutputStream, String, String, String, String)
     */
    static void writeRequest(OutputStream out, String host, String path, String backend, String token,
            String instance) throws IOException {
        checkRequest(host, path, backend, token, instance);
        StringBuilder sb = new StringBuilder(256)
                .append("GET ").append(path).append(" HTTP/1.1\r\n")
                .append("Host: ").append(host).append("\r\n")
                .append("Connection: Upgrade\r\n")
                .append("Upgrade: ").append(UPGRADE_TOKEN).append("\r\n");
        if (token != null) sb.append("Authorization: Bearer ").append(token).append("\r\n");
        sb.append(BACKEND_HEADER).append(": ").append(backend).append("\r\n");
        if (instance != null) sb.append(INSTANCE_HEADER).append(": ").append(instance).append("\r\n");
        sb.append("\r\n");
        out.write(sb.toString().getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    /**
     * Checks that an agent's request can be sent as given.
     *
     * @throws IllegalArgumentException naming the field that cannot, never its value
     */
    static void checkRequest(String host, String path, String backend, String token, String instance) {
        if (!isVisibleAscii(host)) throw new IllegalArgumentException("invalid tunnel host");
        if (path == null || !path.startsWith("/") || !isVisibleAscii(path)) {
            throw new IllegalArgumentException("invalid tunnel path");
        }
        if (!isBackendName(backend)) throw new IllegalArgumentException("invalid backend name");
        if (token != null && !TOKEN68.matcher(token).matches()) {
            throw new IllegalArgumentException("invalid bearer token");
        }
        if (instance != null && !org.microproxy.AgentOptions.isInstance(instance)) {
            throw new IllegalArgumentException("invalid agent instance");
        }
    }

    /** {@link #readRequest(InputStream, String, int)} at {@link #PATH}. */
    static Head readRequest(InputStream in, int maxHeadBytes) throws IOException {
        return readRequest(in, PATH, maxHeadBytes);
    }

    /**
     * Reads and validates an agent's upgrade request, consuming exactly its head.
     *
     * @param in the agent's connection
     * @param path the upgrade path the request must name exactly
     * @param maxHeadBytes the most bytes to read; a longer head is refused with 431
     * @return the request
     * @throws EOFException if the connection ends before the head does
     * @throws HttpParseException if the request is malformed or not a valid upgrade; its status
     *     is the refusal to answer with
     */
    static Head readRequest(InputStream in, String path, int maxHeadBytes) throws IOException {
        return parse(readHead(in, maxHeadBytes, HttpResponseStatus.REQUEST_HEADER_FIELDS_TOO_LARGE), path);
    }

    /** {@link #parse(byte[], String)} at {@link #PATH}. */
    static Head parse(byte[] head) throws HttpParseException {
        return parse(head, PATH);
    }

    /**
     * Validates an upgrade request whose head was already read, for a listener that has the bytes
     * up to and including the empty line. Checks, in order: the line format, a single {@code Host},
     * the request line (exactly {@code path}, {@code GET}, {@code HTTP/1.1}), no body, the upgrade
     * to {@link #UPGRADE_TOKEN} with {@code Connection: upgrade}, a single valid {@link
     * #BACKEND_HEADER}, and at most one valid {@link #INSTANCE_HEADER}.
     *
     * @param head the request head, ending in CRLFCRLF and with nothing after it
     * @param path the upgrade path the request must name exactly
     * @return the request
     * @throws HttpParseException 400 if malformed, 404 for another path, 405 for another method,
     *     426 without the upgrade; the status is the refusal to answer with
     */
    static Head parse(byte[] head, String path) throws HttpParseException {
        Objects.requireNonNull(path, "path");
        HttpResponseStatus malformed = HttpResponseStatus.BAD_REQUEST;
        List<String> lines = lines(head, malformed);
        String[] requestLine = lines.get(0).split(" ", -1);
        if (requestLine.length != 3) throw new HttpParseException(malformed, "malformed request line");
        HttpHeaders headers = headers(lines, malformed);
        // The Host first: a request two parsers may read as for different hosts is a 400, whatever it asks.
        checkHost(headers);
        if (!requestLine[1].equals(path)) {
            throw new HttpParseException(HttpResponseStatus.NOT_FOUND, "not the tunnel path");
        }
        if (!requestLine[0].equals("GET")) {
            throw new HttpParseException(HttpResponseStatus.METHOD_NOT_ALLOWED, "tunnel upgrade must be GET");
        }
        return check(requestLine[2], headers);
    }

    /**
     * Whether a request a user listener's HTTP/1.1 parser read asks for a tunnel, for a relay
     * that takes agents there ({@link org.microproxy.RelayOptions#sameListener()}): its {@code
     * Upgrade} names {@link #UPGRADE_TOKEN}, whatever its method, target or {@code Connection}.
     * Such a request is an agent's, and is the tunnels' to answer ({@link #check(String, String,
     * String, HttpHeaders, String)}), never a user's to route: an agent that asks at another path
     * is refused {@code 404} as on a tunnel port, its credentials never forwarded.
     *
     * @param headers the request's header fields
     * @return whether it asks to upgrade to {@link #UPGRADE_TOKEN}
     */
    static boolean isUpgrade(HttpHeaders headers) {
        return headers.containsValue(HttpHeaderNames.UPGRADE, UPGRADE_TOKEN, true);
    }

    /**
     * Validates an upgrade the user listener's parser read, in {@link #parse(byte[], String)}'s
     * order: a single {@code Host}, exactly {@code path}, then {@code GET}, then as {@link
     * #check(String, HttpHeaders)}.
     *
     * @param method the request's method
     * @param target the request-target as the request line has it
     * @param version the request line's version, such as {@code HTTP/1.1}
     * @param headers the request's header fields, in order
     * @param path the upgrade path the request must name exactly
     * @return the request
     * @throws HttpParseException 400 if malformed, 404 for another path, 405 for another method,
     *     426 without the upgrade; the status is the refusal to answer with
     */
    static Head check(String method, String target, String version, HttpHeaders headers, String path)
            throws HttpParseException {
        checkHost(headers);
        if (!target.equals(path)) throw new HttpParseException(HttpResponseStatus.NOT_FOUND, "not the tunnel path");
        if (!method.equals("GET")) {
            throw new HttpParseException(HttpResponseStatus.METHOD_NOT_ALLOWED, "tunnel upgrade must be GET");
        }
        return check(version, headers);
    }

    /** Refuses ({@code 400}) an upgrade without exactly one {@code Host} field holding one value. */
    private static void checkHost(HttpHeaders headers) throws HttpParseException {
        if (headers.count(HttpHeaderNames.HOST) != 1 || headers.get(HttpHeaderNames.HOST).isEmpty()
                || !ProxyUtils.oneHost(headers)) {
            throw new HttpParseException(HttpResponseStatus.BAD_REQUEST, "tunnel upgrade needs one Host");
        }
    }

    /**
     * Validates an upgrade whose request line (a {@code GET} at the upgrade path) was checked
     * already, as {@link #parse(byte[], String)} does after the request line: the version, a
     * single {@code Host}, no body, the upgrade, at most one {@code Authorization}, a single
     * valid {@link #BACKEND_HEADER}, and at most one {@link #INSTANCE_HEADER}, a valid one.
     *
     * @param version the request line's version, such as {@code HTTP/1.1}
     * @param headers the request's header fields, in order
     * @return the request
     * @throws HttpParseException 400 if malformed, 426 without the upgrade; the status is the
     *     refusal to answer with
     */
    static Head check(String version, HttpHeaders headers) throws HttpParseException {
        HttpResponseStatus malformed = HttpResponseStatus.BAD_REQUEST;
        if (!version.equals("HTTP/1.1")) {
            throw new HttpParseException(malformed, "tunnel upgrade must be HTTP/1.1");
        }
        checkHost(headers);
        checkNoBody(headers);
        if (!headers.containsValue(HttpHeaderNames.UPGRADE, UPGRADE_TOKEN, true)
                || !headers.containsValue(HttpHeaderNames.CONNECTION, "upgrade", true)) {
            throw new HttpParseException(UPGRADE_REQUIRED, "not an upgrade to " + UPGRADE_TOKEN);
        }
        return checkAgent(headers);
    }

    /**
     * Validates an agent's extended {@code CONNECT} (RFC 8441), in the order of {@link
     * #check(String, String, String, HttpHeaders, String)}: a single {@code Host} (the {@code
     * :authority}), exactly {@code path}, then {@link #PROTOCOL} and {@link #VERSION}, no body, and
     * the agent's fields as in an upgrade.
     *
     * @param protocol the request's {@code :protocol}, or null without one
     * @param target the request's {@code :path}, or null without one
     * @param headers the request's fields, its {@code :authority} as {@code Host}
     * @param path the tunnel path the request must name exactly
     * @return the request
     * @throws HttpParseException 400 if malformed or of another version, 404 for another path; the
     *     status is the refusal to answer with
     */
    static Head checkStream(String protocol, String target, HttpHeaders headers, String path)
            throws HttpParseException {
        if (!path.equals(target)) throw new HttpParseException(HttpResponseStatus.NOT_FOUND, "not the tunnel path");
        checkHost(headers);
        if (!PROTOCOL.equals(protocol)) {
            throw new HttpParseException(HttpResponseStatus.BAD_REQUEST, "not an extended CONNECT to " + PROTOCOL);
        }
        if (headers.count(VERSION_HEADER) != 1 || !VERSION.equals(headers.get(VERSION_HEADER))) {
            throw new HttpParseException(HttpResponseStatus.BAD_REQUEST, "tunnel needs one " + VERSION_HEADER + ": "
                    + VERSION);
        }
        checkNoBody(headers);
        return checkAgent(headers);
    }

    /** Refuses ({@code 400}) a request with a body. */
    private static void checkNoBody(HttpHeaders headers) throws HttpParseException {
        if (headers.contains(HttpHeaderNames.TRANSFER_ENCODING)
                || headers.count(HttpHeaderNames.CONTENT_LENGTH) > 1
                || (headers.contains(HttpHeaderNames.CONTENT_LENGTH)
                        && !headers.get(HttpHeaderNames.CONTENT_LENGTH).equals("0"))) {
            throw new HttpParseException(HttpResponseStatus.BAD_REQUEST, "tunnel upgrade has a body");
        }
    }

    /**
     * What the agent says of itself, in an upgrade or an extended {@code CONNECT}: at most one
     * {@code Authorization}, a single valid {@link #BACKEND_HEADER}, and at most one {@link
     * #INSTANCE_HEADER}, a valid one; else {@code 400}.
     */
    private static Head checkAgent(HttpHeaders headers) throws HttpParseException {
        HttpResponseStatus malformed = HttpResponseStatus.BAD_REQUEST;
        if (headers.count(AUTHORIZATION) > 1) {
            throw new HttpParseException(malformed, "more than one Authorization");
        }
        if (headers.count(BACKEND_HEADER) != 1) {
            throw new HttpParseException(malformed, "tunnel upgrade needs one " + BACKEND_HEADER);
        }
        String backend = headers.get(BACKEND_HEADER);
        if (!isBackendName(backend)) throw new HttpParseException(malformed, "invalid backend name");
        if (headers.count(INSTANCE_HEADER) > 1) {
            throw new HttpParseException(malformed, "more than one " + INSTANCE_HEADER);
        }
        if (headers.contains(INSTANCE_HEADER) && !org.microproxy.AgentOptions.isInstance(headers.get(INSTANCE_HEADER))) {
            throw new HttpParseException(malformed, "invalid agent instance");
        }
        return new Head(headers.get(HttpHeaderNames.HOST), backend, headers);
    }

    /** Writes the relay's {@code 101} and flushes it; HTTP/2 from the relay follows it directly. */
    static void writeAccept(OutputStream out) throws IOException {
        out.write(("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + UPGRADE_TOKEN + "\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    /**
     * Writes a refusal of the upgrade and flushes it; the caller then closes the connection. The
     * response is built from the status alone, so it never repeats the request. 401 carries a
     * {@code WWW-Authenticate} challenge, 405 an {@code Allow}, 426 the {@code Upgrade} to use.
     *
     * @param out the agent's connection
     * @param status 400, 401, 403, 404, 405, 426, 429, 431 or 503 (any status a {@link
     *     HttpParseException} from this class carries is among them)
     * @throws IllegalArgumentException for another status
     */
    static void writeRefusal(OutputStream out, int status) throws IOException {
        String reason;
        String extra = "";
        String connection = "close";
        switch (status) {
            case 400 -> reason = "Bad Request";
            case 401 -> {
                reason = "Unauthorized";
                extra = "WWW-Authenticate: " + CHALLENGE + "\r\n";
            }
            case 403 -> reason = "Forbidden";
            case 404 -> reason = "Not Found";
            case 405 -> {
                reason = "Method Not Allowed";
                extra = "Allow: GET\r\n";
            }
            case 426 -> {
                reason = "Upgrade Required";
                extra = "Upgrade: " + UPGRADE_TOKEN + "\r\n";
                connection = "Upgrade, close";
            }
            case 429 -> reason = "Too Many Requests";
            case 431 -> reason = "Request Header Fields Too Large";
            case 503 -> reason = "Service Unavailable";
            default -> throw new IllegalArgumentException("not a tunnel refusal: " + status);
        }
        String body = status + " " + reason + "\n";
        String response = "HTTP/1.1 " + status + " " + reason + "\r\n" + extra
                + "Content-Type: text/plain; charset=us-ascii\r\n"
                + "Content-Length: " + body.length() + "\r\n"
                + "Connection: " + connection + "\r\n\r\n" + body;
        out.write(response.getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    /** {@link #readResponse(InputStream, int)} with {@link #MAX_HEAD_BYTES}. */
    static HttpHeaders readResponse(InputStream in) throws IOException {
        return readResponse(in, MAX_HEAD_BYTES);
    }

    /**
     * Reads the relay's answer to the upgrade, consuming exactly its head: on success the next byte
     * in {@code in} is the relay's first HTTP/2 byte. Interim responses before it ({@code 1xx} but
     * {@code 101}, such as {@code 100} or {@code 103} from a front end) are read and skipped, as
     * RFC 9110 section 15.2 requires.
     *
     * @param in the connection to the relay
     * @param maxHeadBytes the most bytes to read, interim heads included
     * @return the headers of the {@code 101}
     * @throws RefusedException if the relay answered with another final status (its body is not
     *     read)
     * @throws HttpParseException (502) if a head is malformed, the heads are too long, or the
     *     {@code 101} does not upgrade to exactly {@link #UPGRADE_TOKEN}
     * @throws EOFException if the connection ends before the {@code 101} head does
     */
    static HttpHeaders readResponse(InputStream in, int maxHeadBytes) throws IOException {
        if (maxHeadBytes < 4) throw new IllegalArgumentException("maxHeadBytes < 4: " + maxHeadBytes);
        HttpResponseStatus malformed = HttpResponseStatus.BAD_GATEWAY;
        int remaining = maxHeadBytes;
        while (true) {
            // Each head is at least four bytes, so fewer left cannot hold the next.
            if (remaining < 4) throw new HttpParseException(malformed, "tunnel handshake head too large");
            byte[] head = readHead(in, remaining, malformed);
            remaining -= head.length;
            List<String> lines = lines(head, malformed);
            int status = status(lines.get(0), malformed);
            HttpHeaders headers = headers(lines, malformed);
            if (status / 100 == 1 && status != 101) continue; // interim, and without a body
            if (status != 101) throw new RefusedException(status);
            List<String> upgrade = headers.getAllElements(HttpHeaderNames.UPGRADE);
            if (upgrade.size() != 1 || !upgrade.get(0).equalsIgnoreCase(UPGRADE_TOKEN)) {
                throw new HttpParseException(malformed, "101 is not an upgrade to " + UPGRADE_TOKEN);
            }
            return headers;
        }
    }

    /** The three-digit status of an {@code HTTP/1.1} status line, at least 100. */
    private static int status(String statusLine, HttpResponseStatus malformed) throws HttpParseException {
        if (statusLine.length() < 12 || !statusLine.startsWith("HTTP/1.1 ")
                || (statusLine.length() > 12 && statusLine.charAt(12) != ' ')) {
            throw new HttpParseException(malformed, "malformed status line");
        }
        int status = 0;
        for (int i = 9; i < 12; i++) {
            char c = statusLine.charAt(i);
            if (c < '0' || c > '9') throw new HttpParseException(malformed, "malformed status line");
            status = status * 10 + (c - '0');
        }
        if (status < 100) throw new HttpParseException(malformed, "malformed status line");
        return status;
    }

    /**
     * Reads one byte at a time up to and including the first CRLFCRLF, reading no more than
     * {@code maxHeadBytes} bytes.
     */
    static byte[] readHead(InputStream in, int maxHeadBytes, HttpResponseStatus tooLarge) throws IOException {
        if (maxHeadBytes < 4) throw new IllegalArgumentException("maxHeadBytes < 4: " + maxHeadBytes);
        byte[] buf = new byte[Math.min(maxHeadBytes, 512)];
        int n = 0;
        while (true) {
            if (n == maxHeadBytes) throw new HttpParseException(tooLarge, "tunnel handshake head too large");
            int b = in.read();
            if (b < 0) {
                throw new EOFException(n == 0
                        ? "connection closed before the tunnel handshake"
                        : "connection closed in the tunnel handshake");
            }
            if (n == buf.length) buf = Arrays.copyOf(buf, Math.min(maxHeadBytes, buf.length * 2));
            buf[n++] = (byte) b;
            if (n >= 4 && b == '\n' && buf[n - 2] == '\r' && buf[n - 3] == '\n' && buf[n - 4] == '\r') {
                return Arrays.copyOf(buf, n);
            }
        }
    }

    /**
     * Splits a head into its lines (without the final empty one), requiring every line to end in
     * CRLF, no other CR, LF or control character but HTAB, and nothing after the empty line.
     */
    private static List<String> lines(byte[] head, HttpResponseStatus malformed) throws HttpParseException {
        int n = head.length;
        if (n < 4 || head[n - 4] != '\r' || head[n - 3] != '\n' || head[n - 2] != '\r' || head[n - 1] != '\n') {
            throw new HttpParseException(malformed, "head does not end in an empty line");
        }
        List<String> lines = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < n; i++) {
            int b = head[i] & 0xff;
            if (b == '\r') {
                if (i + 1 >= n || head[i + 1] != '\n') throw new HttpParseException(malformed, "bare CR in head");
                if (i == start) {
                    // The empty line: it must be the head's last.
                    if (i + 2 != n) throw new HttpParseException(malformed, "bytes after the empty line");
                    break;
                }
                lines.add(new String(head, start, i - start, StandardCharsets.ISO_8859_1));
                i++;
                start = i + 1;
            } else if (b == '\n') {
                throw new HttpParseException(malformed, "bare LF in head");
            } else if ((b < 0x20 && b != '\t') || b == 0x7f) {
                throw new HttpParseException(malformed, "control character in head");
            }
        }
        if (lines.isEmpty()) throw new HttpParseException(malformed, "empty head");
        return lines;
    }

    /** The header fields of {@code lines} (all but the first), rejecting obsolete line folding. */
    private static HttpHeaders headers(List<String> lines, HttpResponseStatus malformed) throws HttpParseException {
        HttpHeaders headers = new HttpHeaders();
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i);
            char first = line.charAt(0);
            if (first == ' ' || first == '\t') throw new HttpParseException(malformed, "obsolete line folding");
            int colon = line.indexOf(':');
            if (colon <= 0) throw new HttpParseException(malformed, "malformed header line");
            int from = colon + 1;
            int to = line.length();
            while (from < to && (line.charAt(from) == ' ' || line.charAt(from) == '\t')) from++;
            while (to > from && (line.charAt(to - 1) == ' ' || line.charAt(to - 1) == '\t')) to--;
            try {
                headers.add(line.substring(0, colon), line.substring(from, to));
            } catch (IllegalArgumentException e) {
                // A name that is not a token, including whitespace before the colon (RFC 9112 5.1).
                throw new HttpParseException(malformed, "invalid header field name");
            }
        }
        return headers;
    }

    private static boolean isVisibleAscii(String s) {
        if (s == null || s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x20 || c >= 0x7f) return false;
        }
        return true;
    }
}

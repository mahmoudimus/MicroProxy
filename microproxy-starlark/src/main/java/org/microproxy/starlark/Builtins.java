package org.microproxy.starlark;

import com.google.common.collect.ImmutableMap;
import java.lang.System.Logger.Level;
import java.net.URLDecoder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpUtil;
import org.microproxy.http.HttpVersion;
import org.microproxy.http.WebSocketMessage;
import org.microproxy.thirdparty.starlark.annot.Param;
import org.microproxy.thirdparty.starlark.annot.StarlarkBuiltin;
import org.microproxy.thirdparty.starlark.annot.StarlarkMethod;
import org.microproxy.thirdparty.starlark.eval.Allocations;
import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkBytes;
import org.microproxy.thirdparty.starlark.eval.StarlarkCallable;
import org.microproxy.thirdparty.starlark.eval.StarlarkFloat;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;
import org.microproxy.thirdparty.starlark.eval.StarlarkList;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;
import org.microproxy.thirdparty.starlark.eval.StarlarkValue;
import org.microproxy.thirdparty.starlark.eval.Tuple;
import org.microproxy.thirdparty.starlark.eval.TypeConstructorValue;
import org.microproxy.thirdparty.starlark.lib.json.Json;

/**
 * The names every proxy script sees besides the Starlark built-ins: {@code response()}, {@code
 * websocket_message()} and the
 * modules {@code json}, {@code re}, {@code base64}, {@code digest}, {@code codecs}, {@code url},
 * {@code time}, {@code log}, {@code stats} (see {@link ScriptStats}), {@code protobuf} and {@code grpc} (see {@link
 * ProtoBuiltins}), {@code dns} (see {@link DnsBuiltins}), and
 * {@code h2} and {@code h3}, which make frames for {@code on_frame}.
 */
final class Builtins {

    static final ImmutableMap<String, Object> PREDECLARED;

    static {
        ImmutableMap.Builder<String, Object> env = ImmutableMap.builder();
        env.put("json", Json.INSTANCE);
        env.put("re", new Re());
        env.put("base64", new Base64Module());
        env.put("digest", new DigestModule());
        env.put("codecs", new CodecsModule());
        env.put("url", new UrlModule());
        env.put("time", new TimeModule());
        env.put("log", new LogModule());
        env.put("protobuf", new ProtoBuiltins.ProtobufModule());
        env.put("grpc", new ProtoBuiltins.GrpcModule());
        env.put("dns", new DnsBuiltins.DnsModule());
        env.put("h2", new H2Module());
        env.put("h3", new H3Module());
        // The script's metrics: a proxy with metrics gives each script a module of its own registry.
        env.put("stats", ScriptStats.NOOP);
        // The exchange's span, for the hook that runs for it (see ScriptTrace).
        env.put("trace", ScriptTrace.MODULE);
        Starlark.addMethods(env, new Functions());
        // Names for annotations, as in `def on_request(req: Request, ctx: Context) -> Response | None`.
        env.put("Request", TypeConstructorValue.of(ScriptType.REQUEST_CONSTRUCTOR));
        env.put("Response", TypeConstructorValue.of(ScriptType.RESPONSE_CONSTRUCTOR));
        env.put("Headers", TypeConstructorValue.of(ScriptType.HEADERS_CONSTRUCTOR));
        env.put("Context", TypeConstructorValue.of(ScriptType.CONTEXT_CONSTRUCTOR));
        env.put("WebSocketFrame", TypeConstructorValue.of(ScriptType.FRAME_CONSTRUCTOR));
        env.put("WebSocketMessage", TypeConstructorValue.of(ScriptType.WEBSOCKET_MESSAGE_CONSTRUCTOR));
        env.put("Failure", TypeConstructorValue.of(ScriptType.FAILURE_CONSTRUCTOR));
        env.put("Timings", TypeConstructorValue.of(ScriptType.TIMINGS_CONSTRUCTOR));
        env.put("ScriptStats", TypeConstructorValue.of(ScriptType.SCRIPT_STATS_CONSTRUCTOR));
        env.put("ProtoFixed", TypeConstructorValue.of(ScriptType.PROTO_FIXED_CONSTRUCTOR));
        env.put("ProtoGroup", TypeConstructorValue.of(ScriptType.PROTO_GROUP_CONSTRUCTOR));
        env.put("Frame", TypeConstructorValue.of(ScriptType.HTTP_FRAME_CONSTRUCTOR));
        env.put("FrameContext", TypeConstructorValue.of(ScriptType.FRAME_CONTEXT_CONSTRUCTOR));
        env.put("ClientHello", TypeConstructorValue.of(ScriptType.CLIENT_HELLO_CONSTRUCTOR));
        env.put("TcpMessage", TypeConstructorValue.of(ScriptType.TCP_MESSAGE_CONSTRUCTOR));
        env.put("TcpContext", TypeConstructorValue.of(ScriptType.TCP_CONTEXT_CONSTRUCTOR));
        env.put("UdpMessage", TypeConstructorValue.of(ScriptType.UDP_MESSAGE_CONSTRUCTOR));
        env.put("UdpContext", TypeConstructorValue.of(ScriptType.UDP_CONTEXT_CONSTRUCTOR));
        env.put("QuicMessage", TypeConstructorValue.of(ScriptType.QUIC_MESSAGE_CONSTRUCTOR));
        env.put("QuicContext", TypeConstructorValue.of(ScriptType.QUIC_CONTEXT_CONSTRUCTOR));
        PREDECLARED = env.buildOrThrow();
    }

    private Builtins() {}

    /**
     * {@code value}, which a builtin has just made, counted against the allocation budget of the
     * calling thread: its strings and objects ({@link Allocations#ofResult}; its lists, dicts,
     * tuples and bytes count themselves).
     */
    static <T> T created(T value) throws EvalException {
        StarlarkThread.allocateCurrent(Allocations.ofResult(value));
        return value;
    }

    /**
     * {@code data} as text. It fails when that is not valid UTF-8, rather than giving the script
     * something else than what was sent: {@code has_text} tells beforehand.
     */
    static String text(byte[] data) throws EvalException {
        String text = textOrNull(data);
        if (text == null) {
            throw Starlark.errorf("text is not available: the content is not valid UTF-8 (has_text tells beforehand)");
        }
        return text;
    }

    /** {@code data} as text, or null when it is not valid UTF-8. */
    static String textOrNull(byte[] data) {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(data)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            return null;
        }
    }

    static byte[] bytes(Object data, String what) throws EvalException {
        if (data instanceof String s) return s.getBytes(StandardCharsets.UTF_8);
        if (data instanceof StarlarkBytes b) return b.toByteArray();
        throw Starlark.errorf("%s must be bytes or string, not %s", what, Starlark.type(data));
    }

    /** Top-level functions. */
    public static final class Functions {

        @StarlarkMethod(
                name = "response",
                doc = "Makes a response; return it from on_request to answer without contacting the server, "
                        + "or from on_response to replace the server's response.",
                parameters = {
                    @Param(name = "status", named = true, defaultValue = "200"),
                    @Param(name = "body", named = true, defaultValue = "''"),
                    @Param(name = "headers", named = true, defaultValue = "None"),
                    @Param(name = "content_type", named = true, defaultValue = "None"),
                })
        public ScriptResponse response(StarlarkInt status, Object body, Object headers, Object contentType)
                throws EvalException {
            byte[] content = body == Starlark.NONE ? new byte[0] : bytes(body, "body");
            FullHttpResponse response = new DefaultFullHttpResponse(
                    HttpVersion.HTTP_1_1, ScriptResponse.status(status.toInt("status")), content);
            ScriptResponse result = new ScriptResponse(response, false);
            if (contentType instanceof String type) {
                result.headers().set(HttpHeaderNames.CONTENT_TYPE, type);
            } else if (contentType != Starlark.NONE) {
                throw Starlark.errorf("content_type must be a string, not %s", Starlark.type(contentType));
            } else if (content.length > 0) {
                result.headers().set(HttpHeaderNames.CONTENT_TYPE,
                        body instanceof String ? "text/plain; charset=utf-8" : "application/octet-stream");
            }
            if (headers instanceof Dict<?, ?> dict) {
                for (Map.Entry<?, ?> e : dict.entrySet()) {
                    if (!(e.getKey() instanceof String name)) {
                        throw Starlark.errorf("header names are strings, not %s", Starlark.type(e.getKey()));
                    }
                    result.headers().set(name, e.getValue());
                }
            } else if (headers != Starlark.NONE) {
                throw Starlark.errorf("headers must be a dict, not %s", Starlark.type(headers));
            }
            HttpUtil.setContentLength(response, content.length);
            StarlarkThread.allocateCurrent(Allocations.bytes(content.length)); // the body's copy
            return created(result);
        }

        @StarlarkMethod(
                name = "websocket_message",
                doc = "Makes a WebSocket message (text from a string, binary from bytes) for on_websocket_message "
                        + "to return; from_client=True sends it towards the server, False towards the client.",
                parameters = {
                    @Param(name = "content"),
                    @Param(name = "from_client", named = true),
                })
        public ScriptWebSocketMessage websocketMessage(Object content, boolean fromClient) throws EvalException {
            if (content instanceof String text) {
                return new ScriptWebSocketMessage(WebSocketMessage.text(text, fromClient));
            }
            if (content instanceof StarlarkBytes data) {
                return new ScriptWebSocketMessage(WebSocketMessage.binary(data.toByteArray(), fromClient));
            }
            throw Starlark.errorf("content must be a string (text) or bytes (binary), not %s", Starlark.type(content));
        }
    }

    // ---------------------------------------------------------------------------------------
    // re
    // ---------------------------------------------------------------------------------------

    /**
     * Regular expressions with Python's {@code re} function names over {@link java.util.regex}
     * syntax ({@code (?P<name>...)} is accepted too). Matching is abandoned when the calling
     * thread's deadline passes, so a pathological pattern cannot hang a connection.
     */
    @StarlarkBuiltin(name = "re", doc = "Regular expressions (java.util.regex syntax).")
    public static final class Re implements StarlarkValue {

        private static final int CACHE_LIMIT = 512;
        private static final long DEFAULT_BUDGET_MILLIS = 2_000;
        private static final Map<String, Pattern> CACHE = new ConcurrentHashMap<>();
        private static final Pattern PY_NAMED_GROUP = Pattern.compile("\\(\\?P<");
        private static final Pattern PY_BACKREF = Pattern.compile("\\(\\?P=(\\w+)\\)");

        static Pattern compile(String pattern) throws EvalException {
            Pattern p = CACHE.get(pattern);
            if (p != null) return p;
            String java = PY_NAMED_GROUP.matcher(pattern).replaceAll("(?<");
            java = PY_BACKREF.matcher(java).replaceAll("\\\\k<$1>");
            try {
                p = Pattern.compile(java);
            } catch (PatternSyntaxException e) {
                throw Starlark.errorf("bad regular expression: %s", e.getDescription());
            }
            if (CACHE.size() >= CACHE_LIMIT) CACHE.clear();
            CACHE.put(pattern, p);
            return p;
        }

        private static Matcher matcher(String pattern, String input, StarlarkThread thread) throws EvalException {
            long deadline = thread.hasDeadline() ? thread.getDeadlineNanos()
                    : System.nanoTime() + DEFAULT_BUDGET_MILLIS * 1_000_000;
            return compile(pattern).matcher(new Deadline(input, deadline));
        }

        private interface Op<T> {
            T run() throws EvalException, InterruptedException;
        }

        private static <T> T bounded(Op<T> op) throws EvalException, InterruptedException {
            try {
                return op.run();
            } catch (Deadline.Expired e) {
                throw Starlark.errorf("regular expression ran past the deadline");
            } catch (StackOverflowError e) {
                throw Starlark.errorf("regular expression too complex for this input");
            }
        }

        private static final String P = "pattern";

        @StarlarkMethod(name = "match", doc = "Matches at the start of string; a match or None.", allowReturnNones = true,
                useStarlarkThread = true, parameters = {@Param(name = P), @Param(name = "string")})
        public Object match(String pattern, String string, StarlarkThread thread) throws EvalException, InterruptedException {
            return bounded(() -> {
                Matcher m = matcher(pattern, string, thread);
                return m.lookingAt() ? new ReMatch(m.toMatchResult(), m.pattern()) : Starlark.NONE;
            });
        }

        @StarlarkMethod(name = "search", doc = "Finds the first match anywhere; a match or None.", allowReturnNones = true,
                useStarlarkThread = true, parameters = {@Param(name = P), @Param(name = "string")})
        public Object search(String pattern, String string, StarlarkThread thread) throws EvalException, InterruptedException {
            return bounded(() -> {
                Matcher m = matcher(pattern, string, thread);
                return m.find() ? new ReMatch(m.toMatchResult(), m.pattern()) : Starlark.NONE;
            });
        }

        @StarlarkMethod(name = "fullmatch", doc = "Matches the whole string; a match or None.", allowReturnNones = true,
                useStarlarkThread = true, parameters = {@Param(name = P), @Param(name = "string")})
        public Object fullmatch(String pattern, String string, StarlarkThread thread) throws EvalException, InterruptedException {
            return bounded(() -> {
                Matcher m = matcher(pattern, string, thread);
                return m.matches() ? new ReMatch(m.toMatchResult(), m.pattern()) : Starlark.NONE;
            });
        }

        @StarlarkMethod(name = "findall", doc = "All matches: strings, or tuples of groups when the pattern has several.",
                useStarlarkThread = true, parameters = {@Param(name = P), @Param(name = "string")})
        public StarlarkList<Object> findall(String pattern, String string, StarlarkThread thread)
                throws EvalException, InterruptedException {
            return bounded(() -> {
                Matcher m = matcher(pattern, string, thread);
                List<Object> out = new ArrayList<>();
                int groups = m.groupCount();
                while (m.find()) {
                    if (groups == 0) {
                        out.add(m.group());
                    } else if (groups == 1) {
                        out.add(orEmpty(m.group(1)));
                    } else {
                        Object[] g = new Object[groups];
                        for (int i = 0; i < groups; i++) g[i] = orEmpty(m.group(i + 1));
                        out.add(Tuple.of(g));
                    }
                }
                return created(StarlarkList.immutableCopyOf(out));
            });
        }

        @StarlarkMethod(
                name = "sub",
                doc = "Replaces matches with repl: a string (\\1, \\g<name> refer to groups) or a function of the match.",
                useStarlarkThread = true,
                parameters = {
                    @Param(name = P), @Param(name = "repl"), @Param(name = "string"),
                    @Param(name = "count", named = true, defaultValue = "0"),
                })
        public String sub(String pattern, Object repl, String string, StarlarkInt count, StarlarkThread thread)
                throws EvalException, InterruptedException {
            int limit = count.toInt("count");
            if (!(repl instanceof String) && !(repl instanceof StarlarkCallable)) {
                throw Starlark.errorf("repl must be a string or function, not %s", Starlark.type(repl));
            }
            return bounded(() -> {
                Matcher m = matcher(pattern, string, thread);
                StringBuilder out = new StringBuilder();
                int last = 0;
                int n = 0;
                while ((limit <= 0 || n < limit) && m.find()) {
                    out.append(string, last, m.start());
                    MatchResult r = m.toMatchResult();
                    if (repl instanceof String template) {
                        expand(template, r, m.pattern(), out);
                    } else {
                        Object s = Starlark.call(thread, repl, List.of(new ReMatch(r, m.pattern())), Map.of());
                        if (!(s instanceof String str)) {
                            throw Starlark.errorf("repl function must return a string, not %s", Starlark.type(s));
                        }
                        out.append(str);
                    }
                    last = m.end();
                    n++;
                    // A replacement that grows the string past the budget stops as it grows.
                    thread.checkAllocation(Allocations.string(out.length()));
                }
                out.append(string, last, string.length());
                return created(out.toString());
            });
        }

        @StarlarkMethod(
                name = "split",
                doc = "Splits string by matches; captured groups are included, as in Python.",
                useStarlarkThread = true,
                parameters = {@Param(name = P), @Param(name = "string"), @Param(name = "maxsplit", named = true, defaultValue = "0")})
        public StarlarkList<Object> split(String pattern, String string, StarlarkInt maxsplit, StarlarkThread thread)
                throws EvalException, InterruptedException {
            int limit = maxsplit.toInt("maxsplit");
            return bounded(() -> {
                Matcher m = matcher(pattern, string, thread);
                List<Object> out = new ArrayList<>();
                int last = 0;
                int n = 0;
                while ((limit <= 0 || n < limit) && m.find()) {
                    if (m.end() == 0 && m.start() == 0) continue;
                    out.add(string.substring(last, m.start()));
                    for (int i = 1; i <= m.groupCount(); i++) {
                        out.add(m.group(i) == null ? Starlark.NONE : m.group(i));
                    }
                    last = m.end();
                    n++;
                }
                out.add(string.substring(last));
                return created(StarlarkList.immutableCopyOf(out));
            });
        }

        @StarlarkMethod(name = "escape", doc = "Escapes regular expression metacharacters in s.",
                parameters = {@Param(name = "s")})
        public String escape(String s) throws EvalException {
            StringBuilder out = new StringBuilder(s.length());
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if ("\\^$.|?*+()[]{}-#&~ \t\n".indexOf(c) >= 0) out.append('\\');
                out.append(c);
            }
            return created(out.toString());
        }

        private static String orEmpty(String s) {
            return s == null ? "" : s;
        }

        /** Expands a Python-style replacement template. */
        static void expand(String template, MatchResult m, Pattern pattern, StringBuilder out) throws EvalException {
            for (int i = 0; i < template.length(); i++) {
                char c = template.charAt(i);
                if (c != '\\' || i + 1 == template.length()) {
                    out.append(c);
                    continue;
                }
                char n = template.charAt(++i);
                if (Character.isDigit(n)) {
                    int j = i;
                    while (j < template.length() && j < i + 2 && Character.isDigit(template.charAt(j))) j++;
                    out.append(orEmpty(group(m, pattern, Integer.parseInt(template.substring(i, j)))));
                    i = j - 1;
                } else if (n == 'g' && i + 1 < template.length() && template.charAt(i + 1) == '<') {
                    int close = template.indexOf('>', i);
                    if (close < 0) throw Starlark.errorf("unterminated \\g< in replacement");
                    String ref = template.substring(i + 2, close);
                    out.append(orEmpty(ref.chars().allMatch(Character::isDigit)
                            ? group(m, pattern, Integer.parseInt(ref)) : named(m, ref)));
                    i = close;
                } else {
                    switch (n) {
                        case '\\' -> out.append('\\');
                        case 'n' -> out.append('\n');
                        case 't' -> out.append('\t');
                        case 'r' -> out.append('\r');
                        default -> out.append('\\').append(n);
                    }
                }
            }
        }

        static String group(MatchResult m, Pattern pattern, int index) throws EvalException {
            if (index < 0 || index > m.groupCount()) throw Starlark.errorf("invalid group reference %d", index);
            return m.group(index);
        }

        static String named(MatchResult m, String name) throws EvalException {
            try {
                return m.group(name);
            } catch (IllegalArgumentException e) {
                throw Starlark.errorf("unknown group name '%s'", name);
            }
        }
    }

    /** One regular expression match. */
    @StarlarkBuiltin(name = "re.match", doc = "A regular expression match.")
    public static final class ReMatch implements StarlarkValue {

        private final MatchResult m;
        private final Pattern pattern;

        ReMatch(MatchResult m, Pattern pattern) {
            this.m = m;
            this.pattern = pattern;
        }

        private int index(Object g) throws EvalException {
            if (g instanceof StarlarkInt i) {
                int index = i.toInt("group");
                if (index < 0 || index > m.groupCount()) throw Starlark.errorf("no such group %d", index);
                return index;
            }
            if (g instanceof String name) {
                Integer index = pattern.namedGroups().get(name);
                if (index == null) throw Starlark.errorf("no such group '%s'", name);
                return index;
            }
            throw Starlark.errorf("group must be an int or string, not %s", Starlark.type(g));
        }

        @StarlarkMethod(name = "group", doc = "The text of a group (0 = the whole match), or None.",
                allowReturnNones = true, parameters = {@Param(name = "g", defaultValue = "0")})
        public Object group(Object g) throws EvalException {
            String s = m.group(index(g));
            return s == null ? Starlark.NONE : created(s);
        }

        @StarlarkMethod(name = "groups", doc = "All groups as a tuple; None for groups that did not match.")
        public Tuple groups() throws EvalException {
            Object[] out = new Object[m.groupCount()];
            for (int i = 0; i < out.length; i++) {
                String s = m.group(i + 1);
                out[i] = s == null ? Starlark.NONE : s;
            }
            return created(Tuple.of(out));
        }

        @StarlarkMethod(name = "groupdict", doc = "Named groups as a dict.", useStarlarkThread = true)
        public Dict<String, Object> groupdict(StarlarkThread thread) throws EvalException {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<String, Integer> e : pattern.namedGroups().entrySet()) {
                String s = m.group(e.getValue());
                out.put(e.getKey(), s == null ? Starlark.NONE : s);
            }
            return created(Dict.copyOf(thread.mutability(), out));
        }

        @StarlarkMethod(name = "start", doc = "Start offset of a group, or -1.", parameters = {@Param(name = "g", defaultValue = "0")})
        public StarlarkInt start(Object g) throws EvalException {
            return StarlarkInt.of(m.start(index(g)));
        }

        @StarlarkMethod(name = "end", doc = "End offset of a group, or -1.", parameters = {@Param(name = "g", defaultValue = "0")})
        public StarlarkInt end(Object g) throws EvalException {
            return StarlarkInt.of(m.end(index(g)));
        }
    }

    /** Input that aborts matching once a deadline passes. */
    static final class Deadline implements CharSequence {

        static final class Expired extends RuntimeException {
            private static final long serialVersionUID = 1L;

            Expired() {
                super(null, null, false, false);
            }
        }

        private final CharSequence s;
        /** A {@link System#nanoTime()} value. */
        private final long deadline;
        private int reads;

        Deadline(CharSequence s, long deadline) {
            this.s = s;
            this.deadline = deadline;
        }

        @Override
        public char charAt(int index) {
            if ((++reads & 0xFFF) == 0 && System.nanoTime() - deadline > 0) {
                throw new Expired();
            }
            return s.charAt(index);
        }

        @Override
        public int length() {
            return s.length();
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return s.subSequence(start, end);
        }

        @Override
        public String toString() {
            return s.toString();
        }
    }

    // ---------------------------------------------------------------------------------------
    // base64, digest, codecs
    // ---------------------------------------------------------------------------------------

    @StarlarkBuiltin(name = "base64", doc = "Base64 encoding.")
    public static final class Base64Module implements StarlarkValue {

        @StarlarkMethod(name = "encode", doc = "Encodes bytes (or a string's UTF-8) as base64 text.",
                parameters = {@Param(name = "data"), @Param(name = "urlsafe", named = true, defaultValue = "False")})
        public String encode(Object data, Boolean urlsafe) throws EvalException {
            byte[] in = bytes(data, "data");
            // Counted before encoding: four characters for every three bytes.
            StarlarkThread.allocateCurrent(Allocations.string((in.length + 2L) / 3 * 4));
            return (urlsafe ? Base64.getUrlEncoder() : Base64.getEncoder()).encodeToString(in);
        }

        @StarlarkMethod(name = "decode", doc = "Decodes base64 text (padding optional) to bytes.",
                parameters = {@Param(name = "data"), @Param(name = "urlsafe", named = true, defaultValue = "False")})
        public StarlarkBytes decode(String data, Boolean urlsafe) throws EvalException {
            try {
                return StarlarkBytes.of(null, (urlsafe ? Base64.getUrlDecoder() : Base64.getDecoder()).decode(data.strip()));
            } catch (IllegalArgumentException e) {
                throw Starlark.errorf("invalid base64: %s", e.getMessage());
            }
        }
    }

    /**
     * Hashes and HMACs as lowercase hex, and {@code equal}, which compares secrets in constant
     * time: {@code ==} stops at the first differing character, so the time a comparison takes
     * tells an attacker how much of a guessed token was right.
     */
    @StarlarkBuiltin(name = "digest", doc = "Hashes and HMACs, returned as lowercase hex.")
    public static final class DigestModule implements StarlarkValue {

        private static String hash(String algorithm, Object data) throws EvalException {
            try {
                return created(HexFormat.of().formatHex(MessageDigest.getInstance(algorithm).digest(bytes(data, "data"))));
            } catch (GeneralSecurityException e) {
                throw Starlark.errorf("%s unavailable: %s", algorithm, e.getMessage());
            }
        }

        @StarlarkMethod(name = "md5", doc = "MD5 of data, as hex.", parameters = {@Param(name = "data")})
        public String md5(Object data) throws EvalException {
            return hash("MD5", data);
        }

        @StarlarkMethod(name = "sha1", doc = "SHA-1 of data, as hex.", parameters = {@Param(name = "data")})
        public String sha1(Object data) throws EvalException {
            return hash("SHA-1", data);
        }

        @StarlarkMethod(name = "sha256", doc = "SHA-256 of data, as hex.", parameters = {@Param(name = "data")})
        public String sha256(Object data) throws EvalException {
            return hash("SHA-256", data);
        }

        @StarlarkMethod(name = "sha512", doc = "SHA-512 of data, as hex.", parameters = {@Param(name = "data")})
        public String sha512(Object data) throws EvalException {
            return hash("SHA-512", data);
        }

        @StarlarkMethod(
                name = "equal",
                doc = "Whether a and b (bytes, or strings as UTF-8) are equal, using the JDK digest comparison "
                        + "to avoid prefix early exit. UTF-8 conversion, lengths, type checks and JVM timing "
                        + "are outside that comparison guarantee. Prefer bytes and cached expected digests "
                        + "for secret checks.",
                parameters = {@Param(name = "a"), @Param(name = "b")})
        public boolean equal(Object a, Object b) throws EvalException {
            return MessageDigest.isEqual(bytes(a, "a"), bytes(b, "b"));
        }

        @StarlarkMethod(name = "hmac_sha256", doc = "HMAC-SHA256 of data with key, as hex.",
                parameters = {@Param(name = "key"), @Param(name = "data")})
        public String hmacSha256(Object key, Object data) throws EvalException {
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                byte[] k = bytes(key, "key");
                mac.init(new SecretKeySpec(k.length == 0 ? new byte[1] : k, "HmacSHA256"));
                return created(HexFormat.of().formatHex(mac.doFinal(bytes(data, "data"))));
            } catch (GeneralSecurityException e) {
                throw Starlark.errorf("HMAC failed: %s", e.getMessage());
            }
        }
    }

    @StarlarkBuiltin(name = "codecs", doc = "Converts between bytes and strings.")
    public static final class CodecsModule implements StarlarkValue {

        private static Charset charset(String name) throws EvalException {
            try {
                return Charset.forName(name);
            } catch (IllegalArgumentException e) {
                throw Starlark.errorf("unknown encoding %s", name);
            }
        }

        @StarlarkMethod(name = "decode", doc = "Decodes bytes to a string (invalid sequences become U+FFFD).",
                parameters = {@Param(name = "data"), @Param(name = "encoding", defaultValue = "'utf-8'")})
        public String decode(StarlarkBytes data, String encoding) throws EvalException {
            return created(new String(data.toByteArray(), charset(encoding)));
        }

        @StarlarkMethod(name = "encode", doc = "Encodes a string to bytes.",
                parameters = {@Param(name = "s"), @Param(name = "encoding", defaultValue = "'utf-8'")})
        public StarlarkBytes encode(String s, String encoding) throws EvalException {
            return StarlarkBytes.of(null, s.getBytes(charset(encoding)));
        }
    }

    // ---------------------------------------------------------------------------------------
    // url, time, log
    // ---------------------------------------------------------------------------------------

    @StarlarkBuiltin(name = "url", doc = "Percent-encoding and query strings.")
    public static final class UrlModule implements StarlarkValue {

        private static final String UNRESERVED =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
        private static final HexFormat HEX_UPPER = HexFormat.of().withUpperCase();

        @StarlarkMethod(name = "quote", doc = "Percent-encodes s (UTF-8), leaving unreserved characters and safe alone.",
                parameters = {@Param(name = "s"), @Param(name = "safe", named = true, defaultValue = "'/'")})
        public String quote(String s, String safe) throws EvalException {
            return created(percentEncode(s, safe));
        }

        private static String percentEncode(String s, String safe) {
            StringBuilder out = new StringBuilder();
            for (byte b : s.getBytes(StandardCharsets.UTF_8)) {
                char c = (char) (b & 0xff);
                if (c < 0x80 && (UNRESERVED.indexOf(c) >= 0 || safe.indexOf(c) >= 0)) {
                    out.append(c);
                } else {
                    out.append('%').append(HEX_UPPER.toHexDigits(b));
                }
            }
            return out.toString();
        }

        @StarlarkMethod(name = "unquote", doc = "Decodes %XX escapes (UTF-8); '+' is left alone.",
                parameters = {@Param(name = "s")})
        public String unquote(String s) throws EvalException {
            return created(percentDecode(s));
        }

        private static String percentDecode(String s) throws EvalException {
            try {
                return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw Starlark.errorf("invalid percent-encoding: %s", e.getMessage());
            }
        }

        @StarlarkMethod(name = "parse_query", doc = "Parses a query string into a dict of name to list of values.",
                useStarlarkThread = true, parameters = {@Param(name = "query")})
        public Dict<String, Object> parseQuery(String query, StarlarkThread thread) throws EvalException {
            Map<String, List<String>> values = new LinkedHashMap<>();
            for (String pair : query.split("&")) {
                if (pair.isEmpty()) continue;
                int eq = pair.indexOf('=');
                String name = form(eq >= 0 ? pair.substring(0, eq) : pair);
                String value = eq >= 0 ? form(pair.substring(eq + 1)) : "";
                values.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            values.forEach((k, v) -> out.put(k, StarlarkList.copyOf(thread.mutability(), v)));
            return created(Dict.copyOf(thread.mutability(), out));
        }

        @StarlarkMethod(name = "encode_query", doc = "Builds a query string from a dict of name to value or list of values.",
                parameters = {@Param(name = "params")})
        public String encodeQuery(Dict<?, ?> params) throws EvalException {
            StringBuilder out = new StringBuilder();
            for (Map.Entry<?, ?> e : params.entrySet()) {
                String name = Starlark.str(e.getKey(), StarlarkSemantics.DEFAULT);
                Iterable<?> values = e.getValue() instanceof String || !(e.getValue() instanceof Iterable<?>)
                        ? List.of(e.getValue()) : Starlark.toIterable(e.getValue());
                for (Object v : values) {
                    if (!out.isEmpty()) out.append('&');
                    out.append(percentEncode(name, "")).append('=')
                            .append(percentEncode(Starlark.str(v, StarlarkSemantics.DEFAULT), ""));
                }
            }
            return created(out.toString());
        }

        private static String form(String s) throws EvalException {
            return percentDecode(s.replace('+', ' '));
        }
    }

    @StarlarkBuiltin(name = "time", doc = "Clocks.")
    public static final class TimeModule implements StarlarkValue {

        @StarlarkMethod(name = "now", doc = "Seconds since the epoch, as a float.")
        public StarlarkFloat now() {
            return StarlarkFloat.of(System.currentTimeMillis() / 1000.0);
        }

        @StarlarkMethod(name = "monotonic", doc = "Seconds from an arbitrary origin that never goes backwards.")
        public StarlarkFloat monotonic() {
            return StarlarkFloat.of(System.nanoTime() / 1e9);
        }
    }

    @StarlarkBuiltin(name = "log", doc = "Writes to the proxy's log (logger microproxy.script).")
    public static final class LogModule implements StarlarkValue {

        private static final System.Logger LOG = System.getLogger("microproxy.script");

        private static void log(Level level, Object msg, StarlarkThread thread) {
            if (LOG.isLoggable(level)) {
                LOG.log(level, "{0}: {1}", thread.getCallerLocation(),
                        msg instanceof String s ? s : Starlark.str(msg, thread.getSemantics()));
            }
        }

        @StarlarkMethod(name = "debug", useStarlarkThread = true, parameters = {@Param(name = "msg")})
        public void debug(Object msg, StarlarkThread thread) {
            log(Level.DEBUG, msg, thread);
        }

        @StarlarkMethod(name = "info", useStarlarkThread = true, parameters = {@Param(name = "msg")})
        public void info(Object msg, StarlarkThread thread) {
            log(Level.INFO, msg, thread);
        }

        @StarlarkMethod(name = "warn", useStarlarkThread = true, parameters = {@Param(name = "msg")})
        public void warn(Object msg, StarlarkThread thread) {
            log(Level.WARNING, msg, thread);
        }

        @StarlarkMethod(name = "error", useStarlarkThread = true, parameters = {@Param(name = "msg")})
        public void error(Object msg, StarlarkThread thread) {
            log(Level.ERROR, msg, thread);
        }
    }

    // ---------------------------------------------------------------------------------------
    // h2, h3: frames for on_frame
    // ---------------------------------------------------------------------------------------

    /** A header block from a dict (name to value or list of values), a list of (name, value) pairs, or headers. */
    static List<org.microproxy.frames.Field> fields(Object headers) throws EvalException {
        List<org.microproxy.frames.Field> out = new ArrayList<>();
        if (headers instanceof Dict<?, ?> dict) {
            for (Map.Entry<?, ?> e : dict.entrySet()) {
                if (e.getValue() instanceof StarlarkList<?> || e.getValue() instanceof Tuple) {
                    for (Object v : Starlark.toIterable(e.getValue())) out.add(field(e.getKey(), v));
                } else {
                    out.add(field(e.getKey(), e.getValue()));
                }
            }
        } else if (headers instanceof ScriptHeaders h) {
            for (Object item : h.items()) {
                Tuple pair = (Tuple) item;
                out.add(field(pair.get(0), pair.get(1)));
            }
        } else if (headers instanceof StarlarkList<?> || headers instanceof Tuple) {
            for (Object item : Starlark.toIterable(headers)) {
                if (!(item instanceof Tuple || item instanceof StarlarkList<?>) || Starlark.len(item) != 2) {
                    throw Starlark.errorf("header pairs are (name, value) tuples, not %s", Starlark.type(item));
                }
                List<Object> pair = new ArrayList<>();
                for (Object x : Starlark.toIterable(item)) pair.add(x);
                out.add(field(pair.get(0), pair.get(1)));
            }
        } else {
            throw Starlark.errorf("headers must be a dict, a list of (name, value) pairs or headers, not %s",
                    Starlark.type(headers));
        }
        // Pseudo-headers first, as the protocols want them.
        List<org.microproxy.frames.Field> ordered = new ArrayList<>(out.size());
        for (org.microproxy.frames.Field f : out) if (f.isPseudo()) ordered.add(f);
        for (org.microproxy.frames.Field f : out) if (!f.isPseudo()) ordered.add(f);
        return ordered;
    }

    private static org.microproxy.frames.Field field(Object name, Object value) throws EvalException {
        if (!(name instanceof String n)) throw Starlark.errorf("header names are strings, not %s", Starlark.type(name));
        if (!(value instanceof String v)) throw Starlark.errorf("header values are strings, not %s", Starlark.type(value));
        return new org.microproxy.frames.Field(n.toLowerCase(java.util.Locale.ROOT), v);
    }

    private static ScriptHttpFrame made(org.microproxy.frames.HttpFrame frame, StarlarkThread thread)
            throws EvalException {
        return created(new ScriptHttpFrame(frame, null, -1, thread.mutability()));
    }

    /** Makes HTTP/2 frames to return from, or add in, {@code on_frame}. */
    @StarlarkBuiltin(name = "h2", doc = "Makes HTTP/2 frames for on_frame to return.")
    public static final class H2Module implements StarlarkValue {

        /**
         * A DATA frame.
         *
         * @param streamId the stream
         * @param payload bytes, or a string sent as UTF-8
         * @param endStream whether it ends the stream (the proxy decides in the end)
         * @param thread the calling thread
         * @return the frame
         * @throws EvalException for a bad argument
         */
        @StarlarkMethod(name = "data", doc = "A DATA frame.", useStarlarkThread = true, parameters = {
            @Param(name = "stream_id"), @Param(name = "payload"), @Param(name = "end_stream", named = true, defaultValue = "False")})
        public ScriptHttpFrame data(StarlarkInt streamId, Object payload, boolean endStream, StarlarkThread thread)
                throws EvalException {
            try {
                return made(org.microproxy.frames.Http2Frame.data(streamId.toInt("stream_id"), bytes(payload, "payload"), endStream),
                        thread);
            } catch (IllegalArgumentException e) {
                throw Starlark.errorf("%s", e.getMessage());
            }
        }

        /**
         * A HEADERS frame.
         *
         * @param streamId the stream
         * @param headers a dict, a list of (name, value) pairs, or headers; pseudo-headers included
         * @param endStream whether it ends the stream (the proxy decides in the end)
         * @param thread the calling thread
         * @return the frame
         * @throws EvalException for a bad argument
         */
        @StarlarkMethod(name = "headers", doc = "A HEADERS frame.", useStarlarkThread = true, parameters = {
            @Param(name = "stream_id"), @Param(name = "headers"), @Param(name = "end_stream", named = true, defaultValue = "False")})
        public ScriptHttpFrame headers(StarlarkInt streamId, Object headers, boolean endStream, StarlarkThread thread)
                throws EvalException {
            try {
                return made(org.microproxy.frames.Http2Frame.headers(streamId.toInt("stream_id"), fields(headers), endStream), thread);
            } catch (IllegalArgumentException e) {
                throw Starlark.errorf("%s", e.getMessage());
            }
        }

        /**
         * A frame of an extension type.
         *
         * @param type the type code, 10 to 255
         * @param streamId the stream, or 0 for the connection
         * @param payload bytes, or a string sent as UTF-8
         * @param flags the flags, 0 to 255
         * @param thread the calling thread
         * @return the frame
         * @throws EvalException for a bad argument
         */
        @StarlarkMethod(name = "unknown", doc = "A frame of an extension type (10 to 255).", useStarlarkThread = true,
                parameters = {@Param(name = "type"), @Param(name = "stream_id"), @Param(name = "payload"),
                    @Param(name = "flags", named = true, defaultValue = "0")})
        public ScriptHttpFrame unknown(StarlarkInt type, StarlarkInt streamId, Object payload, StarlarkInt flags,
                StarlarkThread thread) throws EvalException {
            try {
                return made(org.microproxy.frames.Http2Frame.unknown(type.toInt("type"), flags.toInt("flags"),
                        streamId.toInt("stream_id"), bytes(payload, "payload")), thread);
            } catch (IllegalArgumentException e) {
                throw Starlark.errorf("%s", e.getMessage());
            }
        }
    }

    /** Makes HTTP/3 frames to return from, or add in, {@code on_frame}. */
    @StarlarkBuiltin(name = "h3", doc = "Makes HTTP/3 frames for on_frame to return.")
    public static final class H3Module implements StarlarkValue {

        /**
         * A DATA frame.
         *
         * @param payload bytes, or a string sent as UTF-8
         * @param thread the calling thread
         * @return the frame
         * @throws EvalException for a bad argument
         */
        @StarlarkMethod(name = "data", doc = "A DATA frame.", useStarlarkThread = true, parameters = {@Param(name = "payload")})
        public ScriptHttpFrame data(Object payload, StarlarkThread thread) throws EvalException {
            return made(org.microproxy.frames.Http3Frame.data(bytes(payload, "payload")), thread);
        }

        /**
         * A HEADERS frame.
         *
         * @param headers a dict, a list of (name, value) pairs, or headers; pseudo-headers included
         * @param thread the calling thread
         * @return the frame
         * @throws EvalException for a bad argument
         */
        @StarlarkMethod(name = "headers", doc = "A HEADERS frame.", useStarlarkThread = true, parameters = {@Param(name = "headers")})
        public ScriptHttpFrame headers(Object headers, StarlarkThread thread) throws EvalException {
            return made(org.microproxy.frames.Http3Frame.headers(fields(headers)), thread);
        }

        /**
         * A frame of an extension or reserved type.
         *
         * @param type the type code: not one HTTP/3 defines or forbids
         * @param payload bytes, or a string sent as UTF-8
         * @param thread the calling thread
         * @return the frame
         * @throws EvalException for a bad argument
         */
        @StarlarkMethod(name = "unknown", doc = "A frame of an extension or reserved type.", useStarlarkThread = true,
                parameters = {@Param(name = "type"), @Param(name = "payload")})
        public ScriptHttpFrame unknown(StarlarkInt type, Object payload, StarlarkThread thread) throws EvalException {
            try {
                return made(org.microproxy.frames.Http3Frame.unknown(type.toLong("type"), bytes(payload, "payload")), thread);
            } catch (IllegalArgumentException e) {
                throw Starlark.errorf("%s", e.getMessage());
            }
        }
    }
}

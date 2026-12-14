package org.microproxy.starlark.stdlib;

import java.util.Arrays;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.annotation.Nullable;
import org.microproxy.thirdparty.larky.objects.type.TypeClassLookup;
import org.microproxy.thirdparty.starlark.annot.Param;
import org.microproxy.thirdparty.starlark.annot.ParamType;
import org.microproxy.thirdparty.starlark.annot.StarlarkBuiltin;
import org.microproxy.thirdparty.starlark.annot.StarlarkMethod;
import org.microproxy.thirdparty.starlark.eval.Allocations;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.NoneType;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkBytes;
import org.microproxy.thirdparty.starlark.eval.StarlarkFloat;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;
import org.microproxy.thirdparty.starlark.eval.StarlarkList;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;
import org.microproxy.thirdparty.starlark.eval.StarlarkValue;
import org.microproxy.thirdparty.starlark.eval.Tuple;
import org.microproxy.thirdparty.starlark.lib.StarlarkEncodable;
import org.microproxy.thirdparty.starlark.lib.json.Json;

/**
 * {@code @stdlib//json}: Python's {@code json} for scripts, with Python's names {@code dumps} and
 * {@code loads} beside Starlark's {@code encode} and {@code decode}. Decoding and indenting use the
 * interpreter's {@code json} module ({@link Json}, the one scripts have predeclared).
 *
 * <p>Encoding follows Python's {@code json.dumps} (as starlarky's JsonModule does since its #774):
 * only None, bool, int, float, str, dict (with string keys), list and tuple are encoded. Any other
 * value, iterable or not (a range, set, bytes, struct, class instance), is passed to the keyword
 * {@code default=} if given and its result is encoded in its place; otherwise encoding fails with
 * Python's "Object of type T is not JSON serializable". As in Starlark, object keys are written in
 * sorted order. The encoder only visits values it writes, so its work is bounded by the output,
 * which is charged to the calling thread's allocation budget as it grows.
 */
@StarlarkBuiltin(name = "json", doc = "JSON encoding and decoding (Python's dumps/loads, Starlark's encode/decode).")
public final class JsonModule implements StarlarkValue {

    static final JsonModule INSTANCE = new JsonModule();

    private JsonModule() {}

    /**
     * Encodes a value as compact JSON with sorted object keys.
     *
     * @param x the Starlark value to encode
     * @param defaultFn a function called with each value that is not JSON serializable, or None
     * @param thread the calling interpreter thread
     * @return the JSON text
     * @throws EvalException if the value cannot be represented as JSON
     * @throws InterruptedException if encoding is interrupted
     */
    @StarlarkMethod(name = "encode", doc = "Encodes x as JSON (keys sorted, no spaces).",
            parameters = {
                @Param(name = "x"),
                @Param(name = "default", named = true, positional = false, defaultValue = "None",
                        doc = "A function called with each value that is not JSON serializable; what it"
                            + " returns is encoded in the value's place."),
            },
            useStarlarkThread = true)
    public String encode(Object x, Object defaultFn, StarlarkThread thread) throws EvalException, InterruptedException {
        // A new Encoder per call: this module is shared by every script that loads it.
        Encoder enc = new Encoder(Starlark.isNullOrNone(defaultFn) ? null : defaultFn, thread);
        try {
            enc.encode(x);
        } catch (StackOverflowError unused) {
            throw Starlark.errorf("nesting depth limit exceeded");
        }
        thread.allocate(Allocations.string(enc.out.length()));
        return enc.out.toString();
    }

    /**
     * Encodes a value using Python-style optional indentation.
     *
     * @param x the Starlark value to encode
     * @param indent the number of spaces, an indentation string or {@code None} for compact output
     * @param defaultFn a function called with each value that is not JSON serializable, or None
     * @param thread the calling interpreter thread
     * @return the JSON text
     * @throws EvalException if the value or indentation cannot be encoded
     * @throws InterruptedException if encoding is interrupted
     */
    @StarlarkMethod(name = "dumps", doc = "Python's json.dumps: encode(x), or encode_indent with indent spaces.",
            parameters = {
                @Param(name = "x"),
                @Param(name = "indent", named = true, defaultValue = "None",
                        allowedTypes = {@ParamType(type = StarlarkInt.class), @ParamType(type = String.class),
                            @ParamType(type = NoneType.class)}),
                @Param(name = "default", named = true, positional = false, defaultValue = "None",
                        doc = "A function called with each value that is not JSON serializable; what it"
                            + " returns is encoded in the value's place."),
            },
            useStarlarkThread = true)
    public String dumps(Object x, Object indent, Object defaultFn, StarlarkThread thread)
            throws EvalException, InterruptedException {
        if (indent == Starlark.NONE) {
            return encode(x, defaultFn, thread);
        }
        String unit = indent instanceof StarlarkInt n ? " ".repeat(Math.max(0, n.toInt("indent"))) : (String) indent;
        return Json.INSTANCE.indent(encode(x, defaultFn, thread), "", unit);
    }

    /**
     * Parses JSON, optionally returning a fallback for malformed input.
     *
     * @param x the JSON text
     * @param defaultValue the fallback, or {@code Starlark.UNBOUND} to report invalid JSON
     * @param thread the calling thread that owns decoded containers
     * @return the decoded Starlark value or the supplied fallback
     * @throws EvalException if JSON is invalid and no fallback was supplied
     */
    @StarlarkMethod(name = "decode", doc = "Decodes a JSON string; returns default (if given) for invalid JSON.",
            parameters = {@Param(name = "x"), @Param(name = "default", named = true, defaultValue = "unbound")},
            useStarlarkThread = true)
    public Object decode(String x, Object defaultValue, StarlarkThread thread) throws EvalException {
        return Json.INSTANCE.decode(x, defaultValue, thread);
    }

    /**
     * Parses JSON from text or strictly decoded UTF-8 bytes.
     *
     * @param s the JSON string or bytes
     * @param thread the calling thread that owns decoded containers
     * @return the decoded Starlark value
     * @throws EvalException if UTF-8 decoding or JSON parsing fails
     */
    @StarlarkMethod(name = "loads", doc = "Python's json.loads: decodes a JSON string (or UTF-8 bytes).",
            parameters = {
                @Param(name = "s", allowedTypes = {@ParamType(type = String.class), @ParamType(type = StarlarkBytes.class)})
            },
            useStarlarkThread = true)
    public Object loads(Object s, StarlarkThread thread) throws EvalException {
        String text = s instanceof StarlarkBytes b ? b.decodeWithCharset("utf-8", "strict") : (String) s;
        return Json.INSTANCE.decode(text, Starlark.UNBOUND, thread);
    }

    /**
     * Reformats JSON with a line prefix and indentation unit.
     *
     * @param s the JSON text to reformat
     * @param prefix the prefix for output lines
     * @param indent the indentation added per nesting level
     * @return the reformatted JSON text
     * @throws EvalException if the input is invalid JSON
     */
    @StarlarkMethod(name = "indent", doc = "Reformats a valid JSON string with indentation.",
            parameters = {
                @Param(name = "s"),
                @Param(name = "prefix", positional = false, named = true, defaultValue = "''"),
                @Param(name = "indent", positional = false, named = true, defaultValue = "'\\t'"),
            })
    public String indent(String s, String prefix, String indent) throws EvalException {
        return Json.INSTANCE.indent(s, prefix, indent);
    }

    /**
     * Encodes a value as JSON and formats it with indentation.
     *
     * @param x the Starlark value to encode
     * @param prefix the prefix for output lines
     * @param indent the indentation added per nesting level
     * @param defaultFn a function called with each value that is not JSON serializable, or None
     * @param thread the calling interpreter thread
     * @return the formatted JSON text
     * @throws EvalException if the value cannot be represented as JSON
     * @throws InterruptedException if encoding is interrupted
     */
    @StarlarkMethod(name = "encode_indent", doc = "encode(x), then indent.",
            parameters = {
                @Param(name = "x"),
                @Param(name = "prefix", positional = false, named = true, defaultValue = "''"),
                @Param(name = "indent", positional = false, named = true, defaultValue = "'\\t'"),
                @Param(name = "default", named = true, positional = false, defaultValue = "None",
                        doc = "A function called with each value that is not JSON serializable; what it"
                            + " returns is encoded in the value's place."),
            },
            useStarlarkThread = true)
    public String encodeIndent(Object x, String prefix, String indent, Object defaultFn, StarlarkThread thread)
            throws EvalException, InterruptedException {
        return Json.INSTANCE.indent(encode(x, defaultFn, thread), prefix, indent);
    }

    /**
     * One encoding. Adapted from starlarky's JsonModule.Encoder (v1.4.1), itself derived from
     * Bazel's {@code net.starlark.java.lib.json.Json} (Copyright 2020 The Bazel Authors, Apache
     * License 2.0), with MicroProxy's allocation checks.
     */
    private static final class Encoder {

        // How many calls of default may be nested, e.g. for a default that returns a new object of
        // the class it is called for each time. Python raises RecursionError; without a limit the
        // Java stack would overflow inside a Starlark call, which reports it as an internal error.
        private static final int MAX_DEFAULT_DEPTH = 200;

        private final StringBuilder out = new StringBuilder();
        // The function given as default=, or null.
        @Nullable private final Object defaultFn;
        // The calling thread: default= runs in it, and the output is charged to its budget.
        private final StarlarkThread thread;
        // The values whose default replacement is being encoded: as in Python's json, a default
        // that returns (a container of) a value it is already replacing is a circular reference.
        private final Set<Object> replacing = Collections.newSetFromMap(new IdentityHashMap<>());

        private Encoder(@Nullable Object defaultFn, StarlarkThread thread) {
            this.defaultFn = defaultFn;
            this.thread = thread;
        }

        private void encode(Object x) throws EvalException, InterruptedException {
            // Stops an output that grows past the allocation budget as it grows.
            thread.checkAllocation(Allocations.string(out.length()));
            if (x instanceof StarlarkEncodable encodable) {
                // Java-defined values may define their own JSON encoding, as for Starlark's json.
                x = encodable.objectForEncoding(thread.getSemantics());
            }

            if (x == Starlark.NONE) {
                out.append("null");
                return;
            }

            if (x instanceof String s) {
                appendQuoted(s);
                return;
            }

            if (x instanceof Boolean || x instanceof StarlarkInt) {
                out.append(x);
                return;
            }

            if (x instanceof StarlarkFloat fl) {
                if (!Double.isFinite(fl.toDouble())) {
                    throw Starlark.errorf("cannot encode non-finite float %s", x);
                }
                out.append(x.toString()); // always contains a decimal point or exponent
                return;
            }

            // e.g. dict (must have string keys)
            if (x instanceof Map<?, ?> m) {
                // Sort keys for determinism.
                Object[] keys = m.keySet().toArray();
                for (Object key : keys) {
                    if (!(key instanceof String)) {
                        throw Starlark.errorf(
                                "%s has %s key, want string", Starlark.type(x), Starlark.type(key));
                    }
                }
                Arrays.sort(keys);

                out.append('{');
                String sep = "";
                for (Object key : keys) {
                    out.append(sep);
                    sep = ",";
                    appendQuoted((String) key);
                    out.append(':');
                    try {
                        encode(m.get(key));
                    } catch (EvalException ex) {
                        throw Starlark.errorf(
                                "in %s key %s: %s",
                                Starlark.type(x), Starlark.repr(key, StarlarkSemantics.DEFAULT), ex.getMessage());
                    }
                }
                out.append('}');
                return;
            }

            // As Python's json, only lists and tuples (including namedtuples) are arrays: other
            // iterables, such as range, set, bytes or a class with __iter__, are not JSON types.
            if (x instanceof StarlarkList || x instanceof Tuple) {
                out.append('[');
                String sep = "";
                int i = 0;
                for (Object elem : (Iterable<?>) x) {
                    out.append(sep);
                    sep = ",";
                    try {
                        encode(elem);
                    } catch (EvalException ex) {
                        throw Starlark.errorf("at %s index %d: %s", Starlark.type(x), i, ex.getMessage());
                    }
                    i++;
                }
                out.append(']');
                return;
            }

            // Anything else, such as a struct or a class instance (iterable or not), is not a JSON
            // type: as Python's json.dumps, encode what default returns in its place, or fail.
            if (defaultFn == null) {
                throw notSerializable(x);
            }
            if (!replacing.add(x)) {
                throw Starlark.errorf("Circular reference detected");
            }
            if (replacing.size() > MAX_DEFAULT_DEPTH) {
                replacing.remove(x);
                throw Starlark.errorf("nesting depth limit exceeded");
            }
            try {
                encode(Starlark.call(thread, defaultFn, List.of(x), Map.of()));
            } finally {
                replacing.remove(x);
            }
        }

        private static EvalException notSerializable(Object x) {
            // Python names the value's class: type(x).__name__ ("C" for an instance of class C).
            return Starlark.errorf(
                    "Object of type %s is not JSON serializable", TypeClassLookup.defaultBehavior(x));
        }

        private void appendQuoted(String s) {
            // String's code points, so that unpaired surrogates map to U+FFFD in the output.
            out.append('"');
            for (int i = 0, n = s.length(); i < n; ) {
                int cp = s.codePointAt(i);

                // ASCII control code?
                if (cp < 0x20) {
                    switch (cp) {
                        case '\b' -> out.append("\\b");
                        case '\f' -> out.append("\\f");
                        case '\n' -> out.append("\\n");
                        case '\r' -> out.append("\\r");
                        case '\t' -> out.append("\\t");
                        default -> {
                            out.append("\\u00");
                            out.append(HEX[(cp >> 4) & 0xf]);
                            out.append(HEX[cp & 0xf]);
                        }
                    }
                    i++;
                    continue;
                }

                // printable ASCII (or DEL 0x7f)? (common case)
                if (cp < 0x80) {
                    if (cp == '"' || cp == '\\') {
                        out.append('\\');
                    }
                    out.append((char) cp);
                    i++;
                    continue;
                }

                // non-ASCII
                if (Character.MIN_SURROGATE <= cp && cp <= Character.MAX_SURROGATE) {
                    cp = 0xFFFD; // unpaired surrogate
                }
                out.appendCodePoint(cp);
                i += Character.charCount(cp);
            }
            out.append('"');
        }
    }

    private static final char[] HEX = "0123456789abcdef".toCharArray();
}

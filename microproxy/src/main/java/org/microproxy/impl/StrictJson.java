package org.microproxy.impl;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads JSON (RFC 8259) that decides who someone is: a text that two readers may read differently
 * is refused. So are two members of one name in an object, unpaired surrogates, control characters
 * in strings, bytes that are not UTF-8, numbers of more than {@value #MAX_NUMBER} characters and
 * nesting deeper than {@value #MAX_DEPTH}. No message repeats anything of the text.
 *
 * <p>Objects become {@link LinkedHashMap}s, arrays lists, whole numbers {@link BigInteger}s, others
 * {@link BigDecimal}s, exactly as written.
 */
final class StrictJson {

    static final int MAX_DEPTH = 16;
    static final int MAX_NUMBER = 40;

    private static final Pattern NUMBER = Pattern.compile("-?(?:0|[1-9][0-9]*+)(\\.[0-9]++)?([eE][+-]?[0-9]{1,3})?");

    private final String s;
    private int at;

    private StrictJson(String s) {
        this.s = s;
    }

    /** The object {@code utf8} is. */
    static Map<String, Object> object(byte[] utf8) {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(utf8)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("not UTF-8");
        }
        StrictJson json = new StrictJson(text);
        json.space();
        if (!json.next('{')) throw json.error("not an object");
        Map<String, Object> object = json.members(1);
        json.space();
        if (json.at < text.length()) throw json.error("text after the object");
        return object;
    }

    private Object value(int depth) {
        space();
        if (at == s.length()) throw error("it ends early");
        char c = s.charAt(at);
        if (c == '{' || c == '[') {
            if (depth > MAX_DEPTH) throw error("nested too deeply");
            at++;
            return c == '{' ? members(depth) : elements(depth);
        }
        if (c == '"') {
            at++;
            return string();
        }
        if (word("true")) return true;
        if (word("false")) return false;
        if (word("null")) return null;
        return number();
    }

    private boolean word(String word) {
        if (!s.startsWith(word, at)) return false;
        at += word.length();
        return true;
    }

    private Map<String, Object> members(int depth) {
        Map<String, Object> members = new LinkedHashMap<>();
        space();
        if (next('}')) return members;
        do {
            space();
            if (!next('"')) throw error("a member without a name");
            String name = string();
            space();
            if (!next(':')) throw error("a member without a colon");
            if (members.containsKey(name)) throw error("two members of one name");
            members.put(name, value(depth + 1));
            space();
        } while (next(','));
        if (!next('}')) throw error("an object without an end");
        return members;
    }

    private List<Object> elements(int depth) {
        List<Object> elements = new ArrayList<>();
        space();
        if (next(']')) return elements;
        do {
            elements.add(value(depth + 1));
            space();
        } while (next(','));
        if (!next(']')) throw error("an array without an end");
        return elements;
    }

    private String string() {
        StringBuilder out = new StringBuilder();
        while (at < s.length()) {
            char c = s.charAt(at++);
            if (c == '"') {
                for (int i = 0; i < out.length(); i++) {
                    char o = out.charAt(i);
                    if (!Character.isSurrogate(o)) continue;
                    if (Character.isLowSurrogate(o) || ++i == out.length() || !Character.isLowSurrogate(out.charAt(i))) {
                        throw error("half a character");
                    }
                }
                return out.toString();
            }
            if (c < ' ') throw error("a control character in a string");
            if (c != '\\') {
                out.append(c);
                continue;
            }
            char e = at < s.length() ? s.charAt(at++) : 0;
            int simple = "\"\\/bfnrt".indexOf(e);
            if (simple >= 0) {
                out.append("\"\\/\b\f\n\r\t".charAt(simple));
            } else if (e == 'u' && at + 4 <= s.length() && s.substring(at, at + 4).matches("[0-9A-Fa-f]{4}")) {
                out.append((char) Integer.parseInt(s.substring(at, at + 4), 16));
                at += 4;
            } else {
                throw error("an unknown escape");
            }
        }
        throw error("a string without an end");
    }

    private Object number() {
        int start = at;
        while (at < s.length() && "+-0123456789.eE".indexOf(s.charAt(at)) >= 0) at++;
        if (at - start > MAX_NUMBER) throw error("a number that is too long");
        String text = s.substring(start, at);
        Matcher m = NUMBER.matcher(text);
        if (!m.matches()) throw error("no value");
        BigDecimal number = new BigDecimal(text);
        // (1e0 is 1, and written so.)
        return number.scale() == 0 ? number.unscaledValue() : number;
    }

    private boolean next(char c) {
        if (at == s.length() || s.charAt(at) != c) return false;
        at++;
        return true;
    }

    private void space() {
        while (at < s.length() && " \t\n\r".indexOf(s.charAt(at)) >= 0) at++;
    }

    private IllegalArgumentException error(String what) {
        return new IllegalArgumentException(what + ", at character " + at);
    }

    /** {@code value}, as {@link #object} gives it, as JSON without white space. */
    static String write(Object value) {
        StringBuilder out = new StringBuilder();
        write(value, out);
        return out.toString();
    }

    private static void write(Object value, StringBuilder out) {
        switch (value) {
            case null -> out.append("null");
            case Map<?, ?> map -> {
                String before = "{";
                for (Map.Entry<?, ?> e : map.entrySet()) {
                    out.append(before);
                    write(e.getKey(), out);
                    out.append(':');
                    write(e.getValue(), out);
                    before = ",";
                }
                out.append(map.isEmpty() ? "{}" : "}");
            }
            case List<?> list -> {
                String before = "[";
                for (Object e : list) {
                    out.append(before);
                    write(e, out);
                    before = ",";
                }
                out.append(list.isEmpty() ? "[]" : "]");
            }
            case String s -> {
                out.append('"');
                for (int i = 0; i < s.length(); i++) {
                    char c = s.charAt(i);
                    if (c == '"' || c == '\\') out.append('\\').append(c);
                    else if (c < ' ') out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
                }
                out.append('"');
            }
            default -> out.append(value);
        }
    }
}

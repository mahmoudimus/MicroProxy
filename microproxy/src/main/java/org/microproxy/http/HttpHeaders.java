package org.microproxy.http;

import java.util.AbstractMap.SimpleImmutableEntry;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import org.microproxy.impl.HeaderChanges;

/**
 * An ordered, case-insensitive multimap of header fields. The original spelling and order of
 * header names is preserved when a message is forwarded.
 *
 * <p>Names must be RFC 9110 tokens and values must not contain CR, LF or NUL; violations throw
 * {@link IllegalArgumentException}, which prevents header injection through filters.
 */
public final class HttpHeaders implements Iterable<Map.Entry<String, String>> {

    private final ArrayList<String> names = new ArrayList<>();
    private final ArrayList<String> values = new ArrayList<>();
    /** The names that were removed, replaced or added since {@link #track}, each once, and the proxy's own rule; or null. */
    private Changes changes;

    private static final class Changes {
        final ArrayList<String> names = new ArrayList<>(4);
        final Predicate<String> always;
        /** What {@link #removeIf} was given, each once and at most {@link #MOST_RULES}; null for none. */
        ArrayList<Predicate<String>> rules;
        /** {@link #clear} removed whatever there might have been. */
        boolean all;

        Changes(Predicate<String> always) {
            this.always = always;
        }
    }

    static {
        HeaderChanges.accessBy(new HeaderChanges.Access() {
            @Override
            public void track(HttpHeaders headers, Predicate<String> always) {
                if (headers.changes == null) headers.changes = new Changes(always);
            }

            @Override
            public boolean isChanged(HttpHeaders headers, String name) {
                return headers.isChanged(name);
            }
        });
    }

    /**
     * Creates an empty header collection.
     */
    public HttpHeaders() {}

    /**
     * Returns a deep copy of these headers.
     *
     * @return an independent copy preserving all field names, values, and order
     */
    public HttpHeaders copy() {
        HttpHeaders copy = new HttpHeaders();
        copy.names.addAll(names);
        copy.values.addAll(values);
        return copy;
    }

    private static final int MOST_RULES = 64;
    private static final java.util.concurrent.atomic.AtomicBoolean SAID_TOO_MANY = new java.util.concurrent.atomic.AtomicBoolean();

    private static System.Logger log() {
        return System.getLogger(HttpHeaders.class.getName());
    }

    private boolean isChanged(String name) {
        Changes c = changes;
        if (c == null) return false;
        if (c.all || c.always.test(name) || contains(c.names, name)) return true;
        if (c.rules == null) return false;
        for (int i = 0; i < c.rules.size(); i++) {
            try {
                // (One not to be seen yet, see contains, throws and so removes.)
                if (c.rules.get(i).test(name)) return true;
            } catch (RuntimeException e) {
                log().log(System.Logger.Level.DEBUG, "a predicate given to removeIf threw when asked about a trailer, which is removed", e);
                return true;
            }
        }
        return false;
    }

    /** Keeps {@code rule}, which may match trailers that no header had the name of. */
    private void removesBy(Predicate<String> rule) {
        Changes c = changes;
        if (c == null || c.all) return;
        if (c.rules == null) c.rules = new ArrayList<>(2);
        for (Predicate<String> kept : c.rules) {
            if (kept == rule) return;
        }
        if (c.rules.size() < MOST_RULES) {
            c.rules.add(rule);
            return;
        }
        c.all = true;
        if (SAID_TOO_MANY.compareAndSet(false, true)) {
            log().log(System.Logger.Level.WARNING, "a request's headers were given more than " + MOST_RULES + " predicates to remove by"
                    + " (HttpHeaders.removeIf): its trailers do not go to the server. This is said once");
        }
    }

    private void changed(String name) {
        Changes c = changes;
        // (A removal of null removes nothing.)
        if (c != null && name != null && !contains(c.names, name)) c.names.add(name);
    }

    private static boolean contains(List<String> names, String name) {
        // (The end of a body may go out on a thread of its own, and a filter may still change the head, which has gone:
        // that changes nothing, but must not fail either. So by index, and an element that is not to be seen yet is null.)
        for (int i = 0; i < names.size(); i++) {
            if (name.equalsIgnoreCase(names.get(i))) return true;
        }
        return false;
    }

    /**
     * Counts the header fields, including repeated names.
     *
     * @return the number of fields
     */
    public int size() {
        return names.size();
    }

    /**
     * Checks whether any fields are present.
     *
     * @return true if there are no fields
     */
    public boolean isEmpty() {
        return names.isEmpty();
    }

    /**
     * Appends a field after validating its name and value.
     *
     * @param name the field name, preserved as supplied
     * @param value the value, converted with String.valueOf
     * @return these headers
     */
    public HttpHeaders add(String name, Object value) {
        names.add(validateName(name));
        values.add(validateValue(String.valueOf(value)));
        changed(name);
        return this;
    }

    /**
     * Appends one field for each supplied value.
     *
     * @param name the field name, preserved as supplied
     * @param values the values to append in iteration order, converted with String.valueOf
     * @return these headers
     */
    public HttpHeaders add(String name, Iterable<?> values) {
        for (Object v : values) {
            add(name, v);
        }
        return this;
    }

    /**
     * Appends every field of {@code other}.
     *
     * @param other the fields to append in their existing order
     * @return these headers
     */
    public HttpHeaders add(HttpHeaders other) {
        // (These may be the other ones.)
        for (int i = 0, size = other.names.size(); i < size; i++) {
            names.add(other.names.get(i));
            values.add(other.values.get(i));
            changed(other.names.get(i));
        }
        return this;
    }

    /**
     * Replaces all fields named {@code name} with a single field, keeping the first position.
     *
     * @param name the field name, matched without regard to case
     * @param value the replacement value, converted with String.valueOf
     * @return these headers
     */
    public HttpHeaders set(String name, Object value) {
        validateName(name);
        String v = validateValue(String.valueOf(value));
        changed(name);
        int first = indexOf(name);
        if (first < 0) {
            names.add(name);
            values.add(v);
            return this;
        }
        values.set(first, v);
        removeFrom(name, first + 1);
        return this;
    }

    /**
     * Replaces all fields named {@code name} with one field per element of {@code values}.
     *
     * @param name the field name, matched without regard to case
     * @param values the replacement values in iteration order, converted with String.valueOf
     * @return these headers
     */
    public HttpHeaders set(String name, Iterable<?> values) {
        remove(name);
        return add(name, values);
    }

    /**
     * Replaces the contents of these headers with {@code other}.
     *
     * @param other the fields to copy, preserving their order
     * @return these headers
     */
    public HttpHeaders set(HttpHeaders other) {
        if (other != this) {
            if (changes != null) {
                HttpHeaders before = copy();
                java.util.stream.Stream.concat(before.names().stream(), other.names().stream())
                        .filter(name -> !before.getAll(name).equals(other.getAll(name))).forEach(this::changed);
            }
            names.clear();
            values.clear();
            names.addAll(other.names);
            values.addAll(other.values);
        }
        return this;
    }

    /**
     * Returns the first value for {@code name}, or {@code null}.
     *
     * @param name the field name, matched without regard to case
     * @return the first matching value, or null if absent
     */
    public String get(String name) {
        int i = indexOf(name);
        return i < 0 ? null : values.get(i);
    }

    /**
     * Returns the first matching value with a fallback for absent fields.
     *
     * @param name the field name, matched without regard to case
     * @param defaultValue the value to return when no field matches
     * @return the first matching value, or defaultValue if absent
     */
    public String get(String name, String defaultValue) {
        String v = get(name);
        return v == null ? defaultValue : v;
    }

    /**
     * Returns all values for {@code name}, in order.
     *
     * @param name the field name, matched without regard to case
     * @return a new list of matching values in field order, or an empty list
     */
    public List<String> getAll(String name) {
        List<String> all = null;
        for (int i = 0; i < names.size(); i++) {
            if (names.get(i).equalsIgnoreCase(name)) {
                if (all == null) all = new ArrayList<>(2);
                all.add(values.get(i));
            }
        }
        return all != null ? all : new ArrayList<>(0);
    }

    /**
     * The number of fields named {@code name}.
     *
     * @param name the field name, matched without regard to case
     * @return the number of matching fields
     */
    public int count(String name) {
        int n = 0;
        for (int i = 0; i < names.size(); i++) {
            if (names.get(i).equalsIgnoreCase(name)) n++;
        }
        return n;
    }

    /**
     * The name of field {@code index} (0 to {@link #size()} - 1), as received.
     *
     * @param index the zero-based field index
     * @return the field name with its original spelling
     */
    public String nameAt(int index) {
        return names.get(index);
    }

    /**
     * The value of field {@code index}.
     *
     * @param index the zero-based field index
     * @return the field value at that index
     */
    public String valueAt(int index) {
        return values.get(index);
    }

    /**
     * Removes every field whose name matches {@code namePredicate}.
     *
     * @param namePredicate the predicate tested against each name in its original spelling
     */
    public void removeIf(Predicate<String> namePredicate) {
        removesBy(namePredicate);
        for (int i = names.size() - 1; i >= 0; i--) {
            if (namePredicate.test(names.get(i))) {
                changed(names.get(i));
                names.remove(i);
                values.remove(i);
            }
        }
    }

    /**
     * Checks whether a field with this name exists.
     *
     * @param name the field name, matched without regard to case
     * @return whether at least one field matches
     */
    public boolean contains(String name) {
        return indexOf(name) >= 0;
    }

    /**
     * Returns true if any comma-separated element of any field named {@code name} equals {@code
     * value}.
     *
     * @param name the field name, matched without regard to case
     * @param value the comma-separated element to find
     * @param ignoreCase whether element comparison ignores case
     * @return whether any matching field contains the element
     */
    public boolean containsValue(String name, String value, boolean ignoreCase) {
        for (int i = 0; i < names.size(); i++) {
            if (names.get(i).equalsIgnoreCase(name) && containsElement(values.get(i), value, ignoreCase)) {
                return true;
            }
        }
        return false;
    }

    /** Whether the comma-separated {@code list} has an element equal to {@code element}, without allocating. */
    static boolean containsElement(String list, String element, boolean ignoreCase) {
        int i = 0;
        int n = list.length();
        while (i <= n) {
            int comma = list.indexOf(',', i);
            int end = comma < 0 ? n : comma;
            int s = i;
            int e = end;
            while (s < e && isOws(list.charAt(s))) s++;
            while (e > s && isOws(list.charAt(e - 1))) e--;
            if (e - s == element.length() && list.regionMatches(ignoreCase, s, element, 0, element.length())) {
                return true;
            }
            if (comma < 0) break;
            i = comma + 1;
        }
        return false;
    }

    /**
     * Removes every field named {@code name}. Returns true if anything was removed.
     *
     * @param name the field name, matched without regard to case
     * @return whether any fields were removed
     */
    public boolean remove(String name) {
        int before = names.size();
        changed(name);
        removeFrom(name, 0);
        return names.size() != before;
    }

    /**
     * Removes all fields.
     *
     * @return these headers
     */
    public HttpHeaders clear() {
        if (changes != null) changes.all = true;
        names.clear();
        values.clear();
        return this;
    }

    /**
     * The distinct field names, in first-seen order and original spelling.
     *
     * @return an unmodifiable snapshot of distinct names in first-seen order
     */
    public Set<String> names() {
        Map<String, String> seen = new LinkedHashMap<>();
        for (String n : names) {
            seen.putIfAbsent(n.toLowerCase(Locale.ROOT), n);
        }
        return Collections.unmodifiableSet(new LinkedHashSet<>(seen.values()));
    }

    /**
     * All fields as (name, value) pairs in order.
     *
     * @return a new list of immutable name/value entries in field order
     */
    public List<Map.Entry<String, String>> entries() {
        List<Map.Entry<String, String>> entries = new ArrayList<>(names.size());
        for (int i = 0; i < names.size(); i++) {
            entries.add(new SimpleImmutableEntry<>(names.get(i), values.get(i)));
        }
        return entries;
    }

    @Override
    public Iterator<Map.Entry<String, String>> iterator() {
        return entries().iterator();
    }

    /**
     * Splits a list-valued header ({@code a, b ,c}) into its trimmed, non-empty elements. Quoted
     * strings are not specially handled, which is fine for the connection-management headers this
     * is used for.
     *
     * @param value the comma-separated header value to split
     * @return the trimmed, nonempty elements in order
     */
    public static List<String> splitList(String value) {
        List<String> out = new ArrayList<>(2);
        for (String part : value.split(",")) {
            String trimmed = trimOws(part);
            if (!trimmed.isEmpty()) {
                out.add(trimmed);
            }
        }
        return out;
    }

    /**
     * Whether {@code c} is optional whitespace (RFC 9110 section 5.6.3): a space or a horizontal tab,
     * and nothing else. A vertical tab, a form feed or a Unicode space is part of a field value:
     * parsers that treat them as whitespace read a vertical tab before {@code chunked} as {@code chunked}, and a
     * parser that does not disagrees with them about where a message ends.
     *
     * @param c the character to test
     * @return whether it is a space or a horizontal tab
     */
    public static boolean isOws(char c) {
        return c == ' ' || c == '\t';
    }

    /**
     * Removes leading and trailing optional whitespace ({@link #isOws}) from {@code s}.
     *
     * @param s the text to trim
     * @return {@code s} without leading or trailing spaces and tabs
     */
    public static String trimOws(String s) {
        int from = 0;
        int to = s.length();
        while (from < to && isOws(s.charAt(from))) from++;
        while (to > from && isOws(s.charAt(to - 1))) to--;
        return from == 0 && to == s.length() ? s : s.substring(from, to);
    }

    /**
     * All comma-separated elements across every field named {@code name}.
     *
     * @param name the field name, matched without regard to case
     * @return the trimmed, nonempty elements in field and element order
     */
    public List<String> getAllElements(String name) {
        List<String> out = new ArrayList<>(2);
        for (int i = 0; i < names.size(); i++) {
            if (names.get(i).equalsIgnoreCase(name)) out.addAll(splitList(values.get(i)));
        }
        return out;
    }

    static boolean isToken(String s) {
        if (s == null || s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
            if (!ok) return false;
        }
        return true;
    }

    private static String validateName(String name) {
        if (!isToken(name)) {
            throw new IllegalArgumentException("invalid header name: " + name);
        }
        return name;
    }

    private static String validateValue(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\r' || c == '\n' || c == 0) {
                throw new IllegalArgumentException("invalid character in header value");
            }
        }
        return value;
    }

    private int indexOf(String name) {
        for (int i = 0; i < names.size(); i++) {
            if (names.get(i).equalsIgnoreCase(name)) {
                return i;
            }
        }
        return -1;
    }

    private void removeFrom(String name, int start) {
        for (int i = names.size() - 1; i >= start; i--) {
            if (names.get(i).equalsIgnoreCase(name)) {
                names.remove(i);
                values.remove(i);
            }
        }
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < names.size(); i++) {
            sb.append(names.get(i)).append(": ").append(values.get(i)).append("\r\n");
        }
        return sb.toString();
    }
}

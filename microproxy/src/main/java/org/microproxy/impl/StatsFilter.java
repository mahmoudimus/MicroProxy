package org.microproxy.impl;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.IntPredicate;
import java.util.regex.PatternSyntaxException;

/**
 * The regular expression of {@code /stats?filter=}, searched for in metric names in time linear in
 * their length. An instance serves one request.
 *
 * <p>The expression comes from anyone who can reach the listener, so {@link java.util.regex} does
 * not fit: it tries the ways to match one after the other, which can take longer than any time
 * worth waiting, and can overflow the stack. A text that throws once a deadline has passed does
 * not bound it either: <code>(?:(?:){2000000000}){2000000000}</code> never reads the text. Here all
 * ways to match go forward together, a character at a time, and the expression's length, its
 * nesting and the size it compiles to are bounded.
 *
 * <p>The syntax is RE2's, as Envoy's filter has it: no lookaround and no backreferences. What is
 * not supported is refused, never read as something else. A metric name is ASCII with no line
 * breaks, so {@code .} is any character, and the flags {@code s}, {@code m} and {@code U} change
 * nothing.
 */
final class StatsFilter {

    /** The longest filter, in characters. */
    static final int MAX_LENGTH = 1024;
    /** The deepest nesting of groups. */
    static final int MAX_DEPTH = 100;
    /** The highest count of a repetition, as RE2 has it. */
    static final int MAX_REPEAT = 1000;
    /** The most instructions a filter compiles to, with every repetition written out. */
    static final int MAX_SIZE = 10_000;

    /** The deadline has passed. */
    static final class TimeoutException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        TimeoutException() {
            super("too late", null, false, false);
        }
    }

    private sealed interface Node {}

    /** A character of {@code set}. */
    private record Char(IntPredicate set) implements Node {}

    /** A place in the name: {@code ^}, {@code $}, {@code b} (a word boundary) or {@code B} (none). */
    private record Place(char kind) implements Node {}

    private record Sequence(List<Node> nodes) implements Node {}

    private record Choice(List<Node> nodes) implements Node {}

    /** {@code node}, {@code min} to {@code max} times; -1 for no maximum. */
    private record Repeat(Node node, int min, int max) implements Node {}

    private static final IntPredicate DIGIT = c -> c >= '0' && c <= '9';
    private static final IntPredicate LOWER = c -> c >= 'a' && c <= 'z';
    private static final IntPredicate UPPER = c -> c >= 'A' && c <= 'Z';
    private static final IntPredicate WORD = DIGIT.or(LOWER).or(UPPER).or(c -> c == '_');
    private static final IntPredicate SPACE = c -> c == ' ' || c >= '\t' && c <= '\r';

    private final String filter;
    private final long deadline;
    private int at;
    private int depth;
    private boolean ignoreCase;

    // The program. An instruction takes a character of its set, or checks its place, or (with
    // neither) goes on at other too, if that is not -1; then it goes on at next. Its end is a match.
    private IntPredicate[] sets = new IntPredicate[32];
    private char[] places = new char[32];
    private int[] next = new int[32];
    private int[] other = new int[32];
    private int size;

    // The search: the instructions that take the next character, those after it, and those already
    // reached (by the mark of the character).
    private int[] now;
    private int[] then;
    private final int[] reached;
    private final int[] stack;
    private int mark;

    /**
     * Compiles {@code filter}.
     *
     * @param deadline when {@link #find} gives up, by {@link System#nanoTime}
     * @throws PatternSyntaxException if it is not valid, not supported or too large
     */
    StatsFilter(String filter, long deadline) {
        this.filter = filter;
        this.deadline = deadline;
        if (filter.length() > MAX_LENGTH) {
            throw new PatternSyntaxException("longer than " + MAX_LENGTH + " characters", filter, -1);
        }
        for (int i = 0; i < filter.length(); i++) {
            if (filter.charAt(i) > 127) throw error("not ASCII, as every metric's name is", i);
        }
        Node node = choice();
        if (more()) throw error("unmatched )", at);
        emit(node);
        this.now = new int[size];
        this.then = new int[size];
        this.reached = new int[size + 1];
        this.stack = new int[2 * size + 2];
    }

    private PatternSyntaxException error(String what, int where) {
        return new PatternSyntaxException(what + ", at character " + (where + 1), filter, where);
    }

    private boolean more() {
        return at < filter.length();
    }

    private boolean take(String s) {
        if (!filter.startsWith(s, at)) return false;
        at += s.length();
        return true;
    }

    /** The alternatives up to a {@code )} or the end; flags set among them hold until there. */
    private Node choice() {
        boolean outer = ignoreCase;
        List<Node> choices = new ArrayList<>();
        do {
            List<Node> nodes = new ArrayList<>();
            while (more() && filter.charAt(at) != '|' && filter.charAt(at) != ')') {
                Node atom = atom();
                if (atom != null) nodes.add(repeated(atom));
            }
            choices.add(new Sequence(nodes));
        } while (take("|"));
        ignoreCase = outer;
        return choices.size() == 1 ? choices.getFirst() : new Choice(choices);
    }

    private Node repeated(Node atom) {
        int[] times = times();
        if (times == null) return atom;
        take("?"); // (as few as possible: that finds the same names)
        int again = at;
        if (times() != null) throw error("a repetition of a repetition", again);
        return new Repeat(atom, times[0], times[1]);
    }

    /** The repetition here, its minimum and maximum; null for none. */
    private int[] times() {
        if (take("*")) return new int[] {0, -1};
        if (take("+")) return new int[] {1, -1};
        if (take("?")) return new int[] {0, 1};
        if (!filter.startsWith("{", at)) return null;
        // (A brace that begins no count is itself.)
        int end = filter.indexOf('}', at);
        if (end < 0) return null;
        String count = filter.substring(at + 1, end);
        int comma = count.indexOf(',');
        String min = comma < 0 ? count : count.substring(0, comma);
        String max = comma < 0 ? count : count.substring(comma + 1);
        if (!isCount(min) || !max.isEmpty() && !isCount(max)) return null;
        int from = count(min);
        int to = max.isEmpty() ? -1 : count(max);
        if (to >= 0 && to < from) throw error("a maximum below its minimum", at);
        at = end + 1;
        return new int[] {from, to};
    }

    /** Whether {@code s} is a number without leading zeros. */
    private static boolean isCount(String s) {
        return !s.isEmpty() && s.chars().allMatch(DIGIT) && (s.length() == 1 || s.charAt(0) != '0');
    }

    private int count(String digits) {
        int n = 0;
        for (int i = 0; i < digits.length(); i++) {
            n = n * 10 + digits.charAt(i) - '0';
            if (n > MAX_REPEAT) throw error("a repetition of more than " + MAX_REPEAT, at);
        }
        return n;
    }

    /** What a repetition may follow; null for what is nothing: flags, an empty quotation. */
    private Node atom() {
        int begin = at;
        if (times() != null) throw error("nothing to repeat", begin);
        char c = filter.charAt(at);
        return switch (c) {
            case '(' -> group();
            case '[' -> new Char(charClass());
            case '\\' -> escape();
            case '.' -> {
                at++;
                yield new Char(any -> true);
            }
            case '^', '$' -> {
                at++;
                yield new Place(c);
            }
            default -> {
                at++;
                yield literal(c);
            }
        };
    }

    private Node literal(int c) {
        return new Char(fold(x -> x == c));
    }

    private Node group() {
        int open = at++;
        if (++depth > MAX_DEPTH) throw error("groups nested more than " + MAX_DEPTH + " deep", open);
        boolean outer = ignoreCase;
        if (take("?")) {
            if (take("P<") || take("<")) {
                int end = filter.indexOf('>', at);
                if (end <= at || !filter.substring(at, end).chars().allMatch(WORD)) {
                    throw error("not a group's name (lookbehind is not supported)", at);
                }
                at = end + 1;
            } else if (flags(open)) {
                depth--;
                return null;
            }
        }
        Node node = choice();
        ignoreCase = outer;
        if (!take(")")) throw error("unclosed group", open);
        depth--;
        return node;
    }

    /** Reads the flags of {@code (?flags)}, for the rest of the group it is in (true), or of {@code (?flags:} (false). */
    private boolean flags(int open) {
        boolean on = true;
        boolean any = true;
        while (more()) {
            char c = filter.charAt(at++);
            switch (c) {
                case 'i', 's', 'm', 'U' -> {
                    if (c == 'i') ignoreCase = on;
                    any = true;
                }
                case '-' -> {
                    if (!on) throw error("a second - among flags", open);
                    on = false;
                    any = false;
                }
                case ':', ')' -> {
                    if (!any) throw error("no flag after the -", open);
                    return c == ')';
                }
                default -> throw error("not supported: (?" + c, open);
            }
        }
        throw error("unclosed group", open);
    }

    private Node escape() {
        if (take("\\Q")) {
            int end = filter.indexOf("\\E", at);
            String quoted = filter.substring(at, end < 0 ? filter.length() : end);
            at = end < 0 ? filter.length() : end + 2;
            List<Node> nodes = new ArrayList<>();
            quoted.chars().forEach(c -> nodes.add(literal(c)));
            if (nodes.isEmpty()) return null;
            // (A repetition is of the last character.)
            nodes.add(repeated(nodes.removeLast()));
            return new Sequence(nodes);
        }
        if (take("\\b")) return new Place('b');
        if (take("\\B")) return new Place('B');
        if (take("\\A")) return new Place('^');
        if (take("\\z")) return new Place('$');
        IntPredicate set = escapedSet();
        return set != null ? new Char(set) : literal(escapedChar());
    }

    /** The set of {@code \d}, {@code \w}, {@code \s} and their opposites; null if none is here. */
    private IntPredicate escapedSet() {
        if (take("\\d")) return DIGIT;
        if (take("\\D")) return DIGIT.negate();
        if (take("\\w")) return WORD;
        if (take("\\W")) return WORD.negate();
        if (take("\\s")) return SPACE;
        if (take("\\S")) return SPACE.negate();
        return null;
    }

    /** An escaped character, itself: punctuation only. */
    private char escapedChar() {
        if (at + 1 == filter.length()) throw error("a backslash with nothing after it", at);
        char c = filter.charAt(at + 1);
        if (WORD.test(c) && c != '_') throw error("not supported: \\" + c, at);
        at += 2;
        return c;
    }

    private IntPredicate charClass() {
        int open = at++;
        boolean not = take("^");
        boolean[] in = new boolean[128];
        for (boolean first = true; first || !take("]"); first = false) {
            if (!more()) throw error("unclosed [", open);
            IntPredicate item = take("[:") ? named() : escapedSet();
            if (item == null) {
                char from = classChar();
                char to = from;
                // (A hyphen that comes last is itself.)
                if (at + 1 < filter.length() && filter.charAt(at) == '-' && filter.charAt(at + 1) != ']') {
                    at++;
                    to = classChar();
                    if (to < from) throw error("a range that ends before it begins", at - 1);
                }
                char last = to;
                item = fold(c -> c >= from && c <= last);
            }
            for (int c = 0; c < in.length; c++) in[c] |= item.test(c);
        }
        return c -> (c < in.length && in[c]) != not;
    }

    private char classChar() {
        char c = filter.charAt(at);
        if (c == '\\') return escapedChar();
        // (Classes in classes, and their intersections, are not RE2's.)
        if (c == '[' || filter.startsWith("&&", at)) throw error("not supported in [], unless escaped: " + c, at);
        at++;
        return c;
    }

    private IntPredicate named() {
        int end = filter.indexOf(":]", at);
        String name = end < 0 ? "" : filter.substring(at, end);
        IntPredicate set = switch (name) {
            case "alnum" -> DIGIT.or(LOWER).or(UPPER);
            case "alpha" -> LOWER.or(UPPER);
            case "digit" -> DIGIT;
            case "lower" -> fold(LOWER);
            case "upper" -> fold(UPPER);
            case "word" -> WORD;
            case "space" -> SPACE;
            default -> throw error("not supported: [:" + name + ":]", at - 2);
        };
        at = end + 2;
        return set;
    }

    private IntPredicate fold(IntPredicate set) {
        if (!ignoreCase) return set;
        return c -> set.test(c) || LOWER.test(c) && set.test(c - 32) || UPPER.test(c) && set.test(c + 32);
    }

    private int instruction(IntPredicate set, char place) {
        if (size == MAX_SIZE) throw new PatternSyntaxException("too large with its repetitions written out", filter, -1);
        if (size == next.length) {
            sets = Arrays.copyOf(sets, 2 * size);
            places = Arrays.copyOf(places, 2 * size);
            next = Arrays.copyOf(next, 2 * size);
            other = Arrays.copyOf(other, 2 * size);
        }
        sets[size] = set;
        places[size] = place;
        next[size] = size + 1;
        other[size] = -1;
        return size++;
    }

    private int jump() {
        return instruction(null, (char) 0);
    }

    private void emit(Node node) {
        switch (node) {
            case Char c -> instruction(c.set, (char) 0);
            case Place p -> instruction(null, p.kind);
            case Sequence s -> s.nodes.forEach(this::emit);
            case Choice c -> {
                List<Integer> ends = new ArrayList<>();
                for (Node choice : c.nodes.subList(0, c.nodes.size() - 1)) {
                    int split = jump();
                    emit(choice);
                    ends.add(jump());
                    other[split] = size;
                }
                emit(c.nodes.getLast());
                for (int end : ends) next[end] = size;
            }
            case Repeat r -> {
                for (int i = 0; i < r.min; i++) {
                    int before = size;
                    emit(r.node);
                    if (size == before) return; // nothing, however often: never counted out
                }
                List<Integer> splits = new ArrayList<>();
                for (int i = r.min; i < r.max || r.max < 0 && splits.isEmpty(); i++) {
                    splits.add(jump());
                    emit(r.node);
                }
                if (r.max < 0) {
                    int again = jump(); // (which may replace next)
                    next[again] = splits.getFirst();
                }
                for (int split : splits) other[split] = size;
            }
        }
    }

    /**
     * Whether the expression is found in {@code name}.
     *
     * @throws TimeoutException if the deadline has passed
     */
    boolean find(String name) {
        int count = 0;
        mark++;
        for (int i = 0; ; i++) {
            if (System.nanoTime() - deadline > 0) throw new TimeoutException();
            // A match may begin at each character.
            count = add(0, name, i, now, count);
            if (count < 0) return true;
            if (i == name.length()) return false;
            char c = name.charAt(i);
            int after = 0;
            mark++;
            for (int k = 0; k < count; k++) {
                if (!sets[now[k]].test(c)) continue;
                after = add(next[now[k]], name, i + 1, then, after);
                if (after < 0) return true;
            }
            int[] swap = now;
            now = then;
            then = swap;
            count = after;
        }
    }

    /**
     * Adds to the {@code count} instructions of {@code list} those from {@code from} on that take the
     * character at {@code i}; returns how many there are then, or -1 for a match.
     */
    private int add(int from, String name, int i, int[] list, int count) {
        int top = 0;
        stack[top++] = from;
        while (top > 0) {
            int p = stack[--top];
            if (p == size) return -1;
            if (reached[p] == mark) continue;
            reached[p] = mark;
            if (sets[p] != null) {
                list[count++] = p;
            } else if (places[p] == 0 || isAt(places[p], name, i)) {
                stack[top++] = next[p];
                if (other[p] >= 0) stack[top++] = other[p];
            }
        }
        return count;
    }

    private static boolean isAt(char place, String name, int i) {
        return switch (place) {
            case '^' -> i == 0;
            case '$' -> i == name.length();
            default -> (place == 'b') == ((i > 0 && WORD.test(name.charAt(i - 1)))
                    != (i < name.length() && WORD.test(name.charAt(i))));
        };
    }
}

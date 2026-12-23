package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Random;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The stats filter's regular expressions: what they find, what is refused, and their bounds. */
class StatsFilterTest {

    private static final List<String> NAMES = List.of("server.live", "cluster.direct.upstream_rq_2xx",
            "cluster.127_0_0_1_8080.upstream_cx_total", "http.edge.downstream_rq_total", "a", "aB-0", "ab.ab_ab",
            "listener.[__1]_8080.downstream_cx_active");

    private static boolean find(String filter, String name) {
        return new StatsFilter(filter, System.nanoTime() + 60_000_000_000L).find(name);
    }

    @ParameterizedTest
    @ValueSource(strings = {"downstream_rq", "^cluster\\.", "^cluster\\.direct\\.upstream_rq_[0-9]xx$", "_total$",
        "^server\\.(live|state)$", "(?i)LIVE", "(?i:SERVER)\\.live", "(?i)a(?-i)B", "a(?i)b|SERVER", "\\d{3,}", "\\d{2}_",
        "_\\d{1,2}_", "x{2}", "upstream_(cx|rq)_(total|[1-5]xx)", ".*", "", "^$", "a|", "\\bab\\b", "\\Bb", "\\w+\\W\\w+\\.",
        "^[^.]+\\.[^.]+$", "[]_]_", "[a-]-?", "[\\w-]+-0", "\\[__1\\]", "[\\[\\]]", "\\Qedge.down\\E", "\\Qserver.\\Elive",
        "\\Q.liv\\E+e$", "^(?:[a-z]+\\.)+[a-z_]+$", "(a*)*$", "(a|b|ab)*?\\.", "(?<name>direct|edge)\\.", "^*a", "\\Aa\\z",
        "(?:){3}a", "(a?){3}B", "(|a)+b", "(?i)[A-C]+-", "(?i)[^A]b", "[^\\d]\\d", "\\S+\\s*$", "a]", "}"})
    void itFindsWhatTheJdkFinds(String filter) {
        Pattern pattern = Pattern.compile(filter);
        for (String name : NAMES) assertEquals(pattern.matcher(name).find(), find(filter, name), filter + " in " + name);
    }

    /** RE2's own forms, which the JDK does not have or reads otherwise. */
    @Test
    void itReadsRe2sForms() {
        assertTrue(find("^[[:lower:]]+\\.(?P<rest>[[:word:]]+)$", "server.live"));
        assertFalse(find("[[:digit:][:upper:]]", "server.live"));
        assertTrue(find("(?i)[[:upper:]]", "server.live"));
        assertFalse(find("a{,2}", "aa"), "a brace that begins no count is itself");
        assertFalse(find("a{02}|a{0,02}", "aa"), "a count with a leading zero is none");
        assertFalse(find("^{x", "a"));
        assertTrue(find("^a{0}$", ""));
        assertTrue(find("(?:_|^){2}[ab]", "_b"), "an empty repetition, then one that is not");
    }

    /** Expressions made at random find the names the JDK's do. */
    @Test
    void itFindsWhatTheJdkFindsAtRandom() {
        Random random = new Random(422);
        int found = 0;
        for (int i = 0; i < 20_000; i++) {
            String filter = random(random, 4);
            Pattern pattern = Pattern.compile(filter);
            StringBuilder name = new StringBuilder();
            for (int n = random.nextInt(9); n > 0; n--) name.append("aabbB.0_".charAt(random.nextInt(8)));
            boolean expected = pattern.matcher(name).find();
            if (expected) found++;
            assertEquals(expected, find(filter, name.toString()), filter + " in " + name);
        }
        assertTrue(found > 4_000 && found < 16_000, "both answers are common: " + found);
    }

    private static String random(Random r, int depth) {
        String[] atoms = {"a", "b", "B", "\\.", ".", "[ab]", "[^a]", "\\d", "\\w", "\\W", "^", "$", "\\b", "\\B", "0", "_"};
        String[] times = {"*", "+", "?", "{2}", "{1,2}", "{0,1}", "{2,}", "*?", "+?", "??"};
        return switch (depth == 0 ? 0 : r.nextInt(7)) {
            case 0, 1 -> atoms[r.nextInt(atoms.length)];
            case 2, 3 -> random(r, depth - 1) + random(r, depth - 1);
            case 4 -> "(?:" + random(r, depth - 1) + "|" + random(r, depth - 1) + ")";
            // (The JDK ends a repetition at an empty one, so these take a character.)
            case 5 -> "(" + random(r, depth - 1) + "[ab_.])" + times[r.nextInt(times.length)];
            default -> "(?i:" + random(r, depth - 1) + ")";
        };
    }

    @ParameterizedTest
    @CsvSource(delimiter = ' ', value = {"[ 1", "a[b 2", "(a 1", "{2} 1", "a|{2} 3", "(?i){2} 5", "({1,}) 2", "\\Q\\E* 5", "a|\\Q\\E{2} 7", "a) 2", "a|* 3", "+a 1", "a** 3", "a*+ 3", "a{2}{3} 5",
        "a{2,1} 2", "a{1001} 2", "a\\ 2", "(a)\\1 4", "\\p{L} 1", "\\Z 1", "a(?=b) 2", "a(?!b) 2", "(?<=a)b 4", "(?>a) 1",
        "(?x)a 1", "(?i 1", "(?i-) 1", "(?--i)a 1", "(?-)a 1", "(?i-:a) 1", "é 1", "a[é] 3", "\\Q\uD83D\uDE00 3", "[b-a] 4", "[a[b]] 3", "[a&&b] 3", "[[:none:]] 2", "[a-\\d] 4"})
    void whatIsNotSupportedIsRefused(String filter, int character) {
        PatternSyntaxException e = assertThrows(PatternSyntaxException.class, () -> find(filter, "a"));
        assertTrue(e.getDescription().endsWith(", at character " + character), filter + ": " + e.getDescription());
    }

    @Test
    void itsSizeIsBounded() {
        assertDoesNotThrow(() -> find("a".repeat(StatsFilter.MAX_LENGTH), "a"));
        assertThrows(PatternSyntaxException.class, () -> find("a".repeat(StatsFilter.MAX_LENGTH + 1), "a"));
        int depth = StatsFilter.MAX_DEPTH;
        assertTrue(find("(".repeat(depth) + "a" + "|x)*".repeat(depth) + "$", "aa"));
        assertThrows(PatternSyntaxException.class, () -> find("(".repeat(depth + 1) + "a" + ")".repeat(depth + 1), "a"));
        assertDoesNotThrow(() -> find("(?:a{10}){900}", "a"));
        assertThrows(PatternSyntaxException.class, () -> find("(?:a{1000}){1000}", "a"));
        assertThrows(PatternSyntaxException.class, () -> find("(?:(?:){0,1000}){1000}", "a"));
    }

    /** What makes a search that tries one way after the other take for ever. */
    @ParameterizedTest
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    @ValueSource(strings = {"(([a-z_.0-9]+)+)+!", "(?:(?:(?:(?:){1000}){1000}){1000}){1000}!", "(a|a)*!", "(.*)*(.*)*(.*)*!"})
    void aCostlyExpressionEnds(String filter) {
        assertFalse(find(filter, "abc_".repeat(100)));
    }

    @Test
    void aSearchEndsAtTheDeadline() {
        StatsFilter filter = new StatsFilter("live", System.nanoTime() - 1);
        assertThrows(StatsFilter.TimeoutException.class, () -> filter.find("server.live"));
    }
}

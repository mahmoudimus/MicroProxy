package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * Fails when the reference pages, the protocol policy guide or {@code --help} describe one of
 * epic #93's limits as {@value #MARKER}: the proxy enforces every one of them, so none may carry
 * the caveat the policy surface shipped with, and the {@code --policy} row and help entry still
 * name each of them.
 */
class EnforcedLimitsDocsTest {

    static final String MARKER = "not enforced yet";

    /** The policy's limits, every one of them enforced. */
    private static final List<String> POLICY_LIMITS = List.of("max_requests_per_connection",
            "max_connection_duration", "drain_timeout", "request_timeout", "stream_idle_timeout", "max_stream_duration",
            "max_headers_count", "max_request_headers_kb", "headers_with_underscores_action");

    /** The pages that described the limits before the proxy enforced them. */
    private static final List<String> PAGES = List.of("reference/cli.md", "reference/properties.md",
            "reference/stats.md", "guides/protocol-policies.md");

    private static List<String> lines(String page) throws IOException {
        return Files.readAllLines(DocsDriftTest.docsDir().resolve(page), StandardCharsets.UTF_8);
    }

    private static List<String> marked(List<String> lines) {
        return lines.stream().filter(l -> l.toLowerCase(Locale.ROOT).contains(MARKER)).toList();
    }

    @Test
    void noPageSaysALimitIsNotEnforcedYet() throws IOException {
        for (String page : PAGES) {
            assertEquals(List.of(), marked(lines(page)), page);
        }
    }

    @Test
    void theHelpSaysNoLimitIsNotEnforcedYet() throws IOException {
        assertEquals(List.of(), marked(List.of(DocsDriftTest.launcherHelp().split("\n"))));
    }

    @Test
    void thePolicyRowAndHelpNameEveryLimit() throws IOException {
        List<String> found = lines("reference/cli.md").stream().filter(l -> l.startsWith("| `--policy ")).toList();
        assertEquals(1, found.size(), "--policy rows: " + found);
        String help = entry(List.of(DocsDriftTest.launcherHelp().split("\n")), "--policy");
        for (String limit : POLICY_LIMITS) {
            assertTrue(found.get(0).contains("`" + limit + "`"), "--policy row names " + limit);
            assertTrue(help.contains(limit), "--policy help names " + limit + ": " + help);
        }
    }

    /** The help entry of {@code flag}: its line and the indented lines that continue it. */
    private static String entry(List<String> help, String flag) {
        List<String> entry = new ArrayList<>();
        for (String line : help) {
            if (entry.isEmpty()) {
                if (line.startsWith("  " + flag + " ")) entry.add(line);
            } else if (line.startsWith("    ") && !line.stripLeading().startsWith("--")) {
                entry.add(line);
            } else {
                break;
            }
        }
        assertTrue(!entry.isEmpty(), "--help has no entry for " + flag);
        return String.join("\n", entry);
    }
}

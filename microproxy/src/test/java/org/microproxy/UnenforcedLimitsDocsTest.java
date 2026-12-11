package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Fails when the reference pages or {@code --help} describe one of epic #93's limits as working
 * before the proxy enforces it: each must say {@value #MARKER} wherever it is described, and
 * nothing else may. The task that enforces a limit removes it from these lists, and the caveat
 * from the pages and the help, together.
 */
class UnenforcedLimitsDocsTest {

    static final String MARKER = "not enforced yet";

    /** The flags of the limits not enforced yet. */
    private static final List<String> FLAGS = List.of("--max-requests-per-connection", "--max-connection-duration",
            "--drain-timeout",
            "--max-headers-count", "--max-request-headers-kb", "--headers-with-underscores",
            "--upstream-max-requests-per-connection", "--upstream-max-connection-duration", "--upstream-drain-timeout");

    /** Their properties keys; those that are policy fields also have a row in the policy table. */
    private static final List<String> KEYS = List.of("max_requests_per_connection", "max_connection_duration",
            "drain_timeout", "max_headers_count",
            "max_request_headers_kb", "headers_with_underscores_action", "upstream_max_requests_per_connection",
            "upstream_max_connection_duration", "upstream_drain_timeout");

    /**
     * The policy's limits that the proxy enforces: the {@code --policy} row and help list them
     * apart, never among those {@value #MARKER}.
     */
    private static final List<String> ENFORCED_POLICY_LIMITS = List.of("request_timeout", "stream_idle_timeout",
            "max_stream_duration");

    /** The stats rows (by a name each row has) that count what these limits will do. */
    private static final List<String> STATS = List.of("downstream_rq_too_many_headers",
            "downstream_rq_headers_with_underscores_dropped", "downstream_cx_max_requests_reached",
            "upstream_cx_max_requests");

    private static List<String> lines(String page) throws IOException {
        return Files.readAllLines(DocsDriftTest.docsDir().resolve(page), StandardCharsets.UTF_8);
    }

    private static String row(List<String> lines, String start) {
        List<String> found = lines.stream().filter(l -> l.startsWith(start)).toList();
        assertEquals(1, found.size(), "rows starting " + start + ": " + found);
        return found.get(0);
    }

    private static long marked(List<String> lines) {
        return lines.stream().filter(l -> l.contains(MARKER)).count();
    }

    @Test
    void theCliReferenceSaysTheLimitsAreNotEnforcedYet() throws IOException {
        List<String> cli = lines("reference/cli.md");
        for (String flag : FLAGS) {
            assertTrue(row(cli, "| `" + flag + " ").contains(MARKER), flag);
        }
        assertTrue(row(cli, "| `--policy ").contains(MARKER), "--policy lists the limits among its fields");
        assertEnforcedLimitsNotAmongTheUnenforced(row(cli, "| `--policy "));
        assertEquals(FLAGS.size() + 1, marked(cli), "only those rows say " + MARKER);
    }

    @Test
    void thePropertiesReferenceSaysTheLimitsAreNotEnforcedYet() throws IOException {
        List<String> properties = lines("reference/properties.md");
        int policyRows = 0;
        for (String key : KEYS) {
            assertTrue(row(properties, "| `" + key + "` |").contains(MARKER), key);
            if (key.startsWith("upstream_")) continue;
            String policy = "| `policy." + key + "` |";
            List<String> found = properties.stream().filter(l -> l.contains(policy)).toList();
            assertEquals(1, found.size(), policy);
            assertTrue(found.get(0).contains(MARKER), policy);
            policyRows++;
        }
        assertEquals(KEYS.size() + policyRows, marked(properties), "only those rows say " + MARKER);
    }

    @Test
    void theStatsReferenceSaysTheirCountersStayAtZero() throws IOException {
        List<String> stats = lines("reference/stats.md");
        for (String stat : STATS) {
            List<String> found = stats.stream().filter(l -> l.startsWith("| `") && l.contains("." + stat + "`")).toList();
            assertEquals(1, found.size(), stat);
            assertTrue(found.get(0).contains(MARKER), stat);
        }
        assertEquals(STATS.size(), marked(stats), "only those rows say " + MARKER);
    }

    @Test
    void theHelpSaysTheLimitsAreNotEnforcedYet() throws IOException {
        List<String> help = List.of(DocsDriftTest.launcherHelp().split("\n"));
        for (String flag : FLAGS) {
            assertTrue(entry(help, flag).contains(MARKER), "--help entry of " + flag + ": " + entry(help, flag));
        }
        assertTrue(entry(help, "--policy").contains(MARKER), "--policy lists the limits among its fields");
        assertEnforcedLimitsNotAmongTheUnenforced(entry(help, "--policy"));
        assertEquals(FLAGS.size() + 1, marked(help), "only those entries say " + MARKER);
    }

    /**
     * {@code policy}, the {@code --policy} row or help entry, lists the unenforced limits from the
     * first of them to {@value #MARKER}: no enforced limit may be among them.
     */
    private static void assertEnforcedLimitsNotAmongTheUnenforced(String policy) {
        int marker = policy.indexOf(MARKER);
        int first = KEYS.stream().filter(k -> !k.startsWith("upstream_")).mapToInt(policy::indexOf).filter(i -> i >= 0)
                .min().orElseThrow(() -> new AssertionError("--policy names no unenforced limit: " + policy));
        assertTrue(first < marker, policy);
        String unenforced = policy.substring(first, marker);
        for (String key : ENFORCED_POLICY_LIMITS) {
            assertTrue(policy.contains(key), "--policy names " + key + ": " + policy);
            assertFalse(unenforced.contains(key), key + " is enforced, yet listed as " + MARKER + ": " + unenforced);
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

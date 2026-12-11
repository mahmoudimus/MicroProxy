package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Fails when a family of the proxy's own stats is not among the prefixes a {@link
 * org.microproxy.stats.StatsSource} may not take: every family {@code docs/reference/stats.md}
 * lists, but those of the sources themselves.
 */
class StatsSourcePrefixesTest {

    private static final Pattern FAMILY = Pattern.compile("^\\| `([a-z][a-z0-9_]*)\\.", Pattern.MULTILINE);

    /** The prefixes of stats sources, which the reference lists among the proxy's. */
    private static final Set<String> SOURCES = Set.of("concurrency_limit", "http_local_rate_limit", "fault", "compressor",
            "mirror", "ext_authz");

    @Test
    void everyFamilyOfTheProxysStatsIsReserved() throws IOException {
        Path page = Path.of("docs/reference/stats.md");
        if (!Files.exists(page)) page = Path.of("..").resolve(page);
        String stats = Files.readString(page, StandardCharsets.UTF_8);
        Set<String> families = new TreeSet<>();
        Matcher m = FAMILY.matcher(stats);
        while (m.find()) families.add(m.group(1));
        families.removeAll(SOURCES);
        Set<String> missing = new TreeSet<>(families);
        missing.removeAll(ProxyStats.RESERVED_PREFIXES);
        assertEquals(Set.of(), missing, "stat families a StatsSource could take; found " + families);
    }
}

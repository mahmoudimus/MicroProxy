package org.microproxy.starlark.stdlib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * Keeps {@code thirdparty/larky/VENDORED.md} and the {@code # Ported from} headers of the ported
 * {@code .star} files in step: every header points at the manifest and has a row, every row names
 * files that exist and carry a header, and every file marked "adapted for MicroProxy" is listed
 * under "MicroProxy changes" (and the reverse).
 */
class VendoredManifestTest {

    private static final String MANIFEST_PATH =
            "microproxy-starlark/src/main/java/org/microproxy/thirdparty/larky/VENDORED.md";
    private static final Path MANIFEST = Path.of("src/main/java/org/microproxy/thirdparty/larky/VENDORED.md");
    private static final List<Path> ROOTS = List.of(
            Path.of("src/main/resources/org/microproxy/starlark"),
            Path.of("src/test/resources/org/microproxy/starlark"));
    private static final String HEADER = "# Ported from ";
    private static final String ADAPTED = ", adapted for MicroProxy. ";
    private static final Pattern CODE = Pattern.compile("`([^`]+)`");
    private static final Pattern BRACES = Pattern.compile("\\{([^{}]*)}");

    /** Root-relative path -> header line, for every .star file that has one. */
    private static Map<String, String> headers() throws IOException {
        Map<String, String> out = new TreeMap<>();
        for (Path root : ROOTS) {
            try (Stream<Path> files = Files.walk(root)) {
                for (Path p : (Iterable<Path>) files.filter(f -> f.toString().endsWith(".star"))::iterator) {
                    String rel = root.relativize(p).toString().replace('\\', '/');
                    for (String line : Files.readAllLines(p, StandardCharsets.UTF_8)) {
                        if (line.startsWith(HEADER)) {
                            assertTrue(out.put(rel, line) == null, rel + " is in both roots");
                            break;
                        }
                    }
                }
            }
        }
        return out;
    }

    /** Expands one level of {@code {a,b}} groups, as the manifest writes them. */
    static List<String> expand(String path) {
        Matcher m = BRACES.matcher(path);
        if (!m.find()) {
            return List.of(path);
        }
        List<String> out = new ArrayList<>();
        for (String alt : m.group(1).split(",")) {
            out.addAll(expand(path.substring(0, m.start()) + alt + path.substring(m.end())));
        }
        return out;
    }

    private static String manifest() throws IOException {
        return Files.readString(MANIFEST, StandardCharsets.UTF_8);
    }

    /** The paths in the first cell of each table row. */
    private static Set<String> rowPaths(String manifest) {
        Set<String> out = new TreeSet<>();
        for (String line : manifest.split("\n")) {
            if (!line.startsWith("| `")) {
                continue;
            }
            String first = line.substring(1, line.indexOf('|', 1));
            Matcher m = CODE.matcher(first);
            while (m.find()) {
                out.addAll(expand(m.group(1)));
            }
        }
        return out;
    }

    /** The paths named at the start of each bullet under "## MicroProxy changes". */
    private static Set<String> changedPaths(String manifest) {
        int start = manifest.indexOf("## MicroProxy changes");
        int end = manifest.indexOf("\n## ", start + 1);
        assertTrue(start >= 0 && end > start, "no MicroProxy changes section");
        Set<String> out = new TreeSet<>();
        for (String line : manifest.substring(start, end).split("\n")) {
            Matcher m = CODE.matcher(line);
            if (line.startsWith("- ") && m.find() && m.start() == 2) {
                out.addAll(expand(m.group(1)));
            }
        }
        return out;
    }

    @Test
    void braceExpansion() {
        assertEquals(List.of("stdlib/io/_io.star", "stdlib/io/StringIO.star"), expand("stdlib/io/{_io,StringIO}.star"));
        assertEquals(List.of("a.star"), expand("a.star"));
    }

    @Test
    void everyHeaderPointsAtTheManifestAndHasARow() throws IOException {
        Map<String, String> headers = headers();
        Set<String> rows = rowPaths(manifest());
        assertTrue(headers.size() >= 50, "found only " + headers.size() + " headers");
        for (Map.Entry<String, String> e : headers.entrySet()) {
            assertTrue(e.getValue().endsWith(". See " + MANIFEST_PATH + "."), e.getKey() + ": " + e.getValue());
            assertTrue(rows.contains(e.getKey()), e.getKey() + " has a header but no row in VENDORED.md");
        }
    }

    @Test
    void everyRowNamesAPortedFile() throws IOException {
        Set<String> headed = headers().keySet();
        for (String path : rowPaths(manifest())) {
            assertTrue(headed.contains(path), path + " has a row in VENDORED.md but no file with a header");
        }
    }

    @Test
    void adaptedFilesAreListedAsChanged() throws IOException {
        Set<String> changed = changedPaths(manifest());
        Set<String> rows = rowPaths(manifest());
        for (Map.Entry<String, String> e : headers().entrySet()) {
            boolean adapted = e.getValue().contains(ADAPTED);
            assertEquals(adapted, changed.contains(e.getKey()),
                    e.getKey() + (adapted ? " says it was adapted but is not under MicroProxy changes"
                            : " is under MicroProxy changes but its header does not say adapted"));
        }
        for (String path : changed) {
            if (rows.contains(path)) {
                assertTrue(headers().get(path).contains(ADAPTED), path);
            }
        }
    }
}

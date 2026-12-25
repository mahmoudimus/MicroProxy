package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.microproxy.thirdparty.starlark.annot.StarlarkBuiltin;
import org.microproxy.thirdparty.starlark.annot.StarlarkMethod;
import org.microproxy.thirdparty.starlark.eval.StarlarkValue;
import org.junit.jupiter.api.Test;

/**
 * The interpreter finds the functions scripts can call by reflection, which a native image has only for the classes its
 * metadata names. This test makes that list from the compiled classes and compares it with the committed file; with
 * {@code -Dmicroproxy.metadata.write=true} it writes the file instead.
 */
class NativeImageMetadataTest {
    private static final Path FILE = Path.of("src/main/resources/META-INF/native-image/io.github.mahmoudimus/microproxy-starlark/reachability-metadata.json");

    @Test
    void theMetadataNamesEveryClassScriptsReach() throws Exception {
        List<String> names = reflected();
        assertTrue(names.size() > 50, names.toString());
        StringBuilder json = new StringBuilder("{\n  \"reflection\": [\n");
        for (int i = 0; i < names.size(); i++) {
            json.append("    {\"type\": \"").append(names.get(i)).append("\", \"allDeclaredMethods\": true}")
                    .append(i + 1 < names.size() ? ",\n" : "\n");
        }
        json.append("  ],\n  \"resources\": [\n    {\"glob\": \"org/microproxy/starlark/stdlib/**\"}\n  ]\n}\n");
        if (Boolean.getBoolean("microproxy.metadata.write")) {
            Files.createDirectories(FILE.getParent());
            Files.writeString(FILE, json);
        }
        assertEquals(json.toString(), Files.readString(FILE), "run this test with -Dmicroproxy.metadata.write=true");
    }

    private static List<String> reflected() throws IOException, URISyntaxException {
        Path classes = Path.of(StarlarkScript.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        try (Stream<Path> files = Files.walk(classes)) {
            return files.map(f -> classes.relativize(f).toString().replace(java.io.File.separatorChar, '.'))
                    .filter(n -> n.endsWith(".class") && !n.contains("module-info")).map(n -> n.substring(0, n.length() - 6))
                    .filter(NativeImageMetadataTest::reachedByScripts).sorted().toList();
        }
    }

    private static boolean reachedByScripts(String name) {
        try {
            Class<?> type = Class.forName(name, false, NativeImageMetadataTest.class.getClassLoader());
            if (StarlarkValue.class.isAssignableFrom(type) || type.isAnnotationPresent(StarlarkBuiltin.class)) return true;
            for (Method method : type.getDeclaredMethods()) {
                if (method.isAnnotationPresent(StarlarkMethod.class)) return true;
            }
            return false;
        } catch (ClassNotFoundException | NoClassDefFoundError e) {
            return false; // compiled against an annotation that is not there at run time
        }
    }
}

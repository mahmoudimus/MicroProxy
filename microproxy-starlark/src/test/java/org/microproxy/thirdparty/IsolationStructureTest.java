package org.microproxy.thirdparty;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.GenericArrayType;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.lang.reflect.TypeVariable;
import java.lang.reflect.WildcardType;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;

/**
 * Structural isolation check, run as a ratchet (adapted from starlarky #848's
 * IsolationStructureTest).
 *
 * <p>Loaded library modules are shared, frozen, by every script and connection, so a value
 * reachable from them must not keep an evaluation's {@link StarlarkThread} or a shared exception.
 * This test reads the declared fields of every class in this module's main output under {@code
 * org.microproxy.thirdparty.larky}, {@code org.microproxy.thirdparty.starlark} and {@code
 * org.microproxy.starlark}, and reports:
 *
 * <ul>
 *   <li>{@code THREAD}: a field (instance or static, synthetic included, so an anonymous class that
 *       captures a thread shows up as its {@code val$...} field) whose type mentions {@code
 *       StarlarkThread} anywhere: the field type, an array element, or a generic argument.
 *   <li>{@code SHARED_THROWABLE}: a static field whose type mentions a {@code Throwable} anywhere.
 *       Starlark records an exception's call stack the first time it is raised, so a shared one
 *       shows the first evaluation's file, lines and function names to every later one.
 * </ul>
 *
 * <p>Not covered, unlike upstream, which reads bytecode with ASM (a test dependency MicroProxy does
 * not take): lambdas that capture a {@code StarlarkThread} (reflection cannot see a lambda's
 * captures), and upstream's {@code STATIC}, {@code NONFINAL} and {@code MUTABLE} rules, which
 * need the bytecode to tell an immutable factory's result from a mutable collection.
 *
 * <p>The allowlist {@code isolation-allowlist.txt} (tab separated: kind, {@code class#field:type},
 * a one-line reason; {@code #} starts a comment) records the fields that hold a thread or a
 * throwable for a good reason. The test fails on a violation that is not listed, on a listed entry
 * that no longer exists, and on an entry without a reason.
 *
 * <p>Set {@code -Disolation.print=true} to print the current violations in allowlist format.
 */
class IsolationStructureTest {

    private static final List<String> PACKAGES = List.of(
            "org/microproxy/thirdparty/larky/", "org/microproxy/thirdparty/starlark/", "org/microproxy/starlark/");

    /** Classes that must be among the scanned ones; guards against scanning the wrong output. */
    private static final List<String> MUST_SCAN = List.of(
            "org.microproxy.thirdparty.larky.modules.types.structs.SimpleStruct",
            "org.microproxy.thirdparty.larky.modules.types.LarkyIterator",
            "org.microproxy.thirdparty.larky.objects.LarkySuper",
            "org.microproxy.thirdparty.starlark.eval.StarlarkBytes",
            "org.microproxy.starlark.stdlib.Stdlib");

    private static Path classesRoot() throws URISyntaxException {
        return Path.of(StarlarkThread.class.getProtectionDomain().getCodeSource().getLocation().toURI());
    }

    private static List<Class<?>> scannedClasses() throws Exception {
        Path root = classesRoot();
        assertTrue(Files.isDirectory(root), "the main classes are not a directory: " + root);
        List<Class<?>> classes = new ArrayList<>();
        ClassLoader loader = IsolationStructureTest.class.getClassLoader();
        try (Stream<Path> files = Files.walk(root)) {
            for (Path file : (Iterable<Path>) files::iterator) {
                String relative = root.relativize(file).toString().replace(file.getFileSystem().getSeparator(), "/");
                if (!relative.endsWith(".class") || relative.endsWith("module-info.class")
                        || relative.endsWith("package-info.class")) {
                    continue;
                }
                if (PACKAGES.stream().noneMatch(relative::startsWith)) continue;
                String name = relative.substring(0, relative.length() - ".class".length()).replace('/', '.');
                classes.add(Class.forName(name, false, loader));
            }
        }
        return classes;
    }

    /** The violations found now: kind to keys. */
    private static Map<String, Set<String>> violations() throws Exception {
        Map<String, Set<String>> found = new TreeMap<>();
        found.put("THREAD", new TreeSet<>());
        found.put("SHARED_THROWABLE", new TreeSet<>());
        Set<String> scanned = new HashSet<>();
        for (Class<?> c : scannedClasses()) {
            scanned.add(c.getName());
            for (Field f : c.getDeclaredFields()) {
                String key = c.getName() + "#" + f.getName() + ":" + f.getType().getTypeName();
                Type type = f.getGenericType();
                if (mentions(type, StarlarkThread.class, new HashSet<>())) {
                    found.get("THREAD").add(key);
                }
                if (Modifier.isStatic(f.getModifiers()) && mentions(type, Throwable.class, new HashSet<>())) {
                    found.get("SHARED_THROWABLE").add(key);
                }
            }
        }
        for (String required : MUST_SCAN) {
            assertTrue(scanned.contains(required), required + " was not scanned; scanned " + scanned.size());
        }
        return found;
    }

    /** Whether {@code type} is, or has as an element or generic argument, a subtype of {@code target}. */
    private static boolean mentions(Type type, Class<?> target, Set<Type> seen) {
        if (!seen.add(type)) return false;
        if (type instanceof Class<?> c) {
            if (c.isArray()) return mentions(c.getComponentType(), target, seen);
            return target.isAssignableFrom(c);
        }
        if (type instanceof ParameterizedType p) {
            if (mentions(p.getRawType(), target, seen)) return true;
            for (Type arg : p.getActualTypeArguments()) {
                if (mentions(arg, target, seen)) return true;
            }
            return false;
        }
        if (type instanceof GenericArrayType a) return mentions(a.getGenericComponentType(), target, seen);
        if (type instanceof WildcardType w) {
            for (Type bound : w.getUpperBounds()) {
                if (mentions(bound, target, seen)) return true;
            }
            for (Type bound : w.getLowerBounds()) {
                if (mentions(bound, target, seen)) return true;
            }
            return false;
        }
        if (type instanceof TypeVariable<?> v) {
            for (Type bound : v.getBounds()) {
                if (mentions(bound, target, seen)) return true;
            }
        }
        return false;
    }

    /** The allowlist: kind to key to reason. */
    private static Map<String, Map<String, String>> allowlist() throws IOException {
        Map<String, Map<String, String>> allowed = new TreeMap<>();
        try (InputStream in = IsolationStructureTest.class.getResourceAsStream("isolation-allowlist.txt")) {
            if (in == null) fail("no isolation-allowlist.txt next to " + IsolationStructureTest.class.getName());
            int lineNumber = 0;
            for (String line : new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\n")) {
                lineNumber++;
                if (line.isBlank() || line.startsWith("#")) continue;
                String[] parts = line.split("\t", -1);
                if (parts.length != 3) fail("allowlist line " + lineNumber + " is not KIND<TAB>key<TAB>reason: " + line);
                String reason = parts[2].trim();
                if (reason.isEmpty() || reason.startsWith("TODO")) {
                    fail("allowlist line " + lineNumber + " gives no reason: " + line);
                }
                if (allowed.computeIfAbsent(parts[0], k -> new TreeMap<>()).put(parts[1], reason) != null) {
                    fail("allowlist line " + lineNumber + " repeats " + parts[1]);
                }
            }
        }
        return allowed;
    }

    @Test
    void sharedValuesKeepNoThreadOrException() throws Exception {
        Map<String, Set<String>> found = violations();
        if (Boolean.getBoolean("isolation.print")) {
            found.forEach((kind, keys) -> keys.forEach(key -> System.out.println(kind + "\t" + key + "\t")));
        }
        Map<String, Map<String, String>> allowed = allowlist();
        for (String kind : allowed.keySet()) {
            assertTrue(found.containsKey(kind), "unknown kind in the allowlist: " + kind);
        }
        List<String> problems = new ArrayList<>();
        found.forEach((kind, keys) -> {
            Map<String, String> ok = allowed.getOrDefault(kind, Map.of());
            for (String key : keys) {
                if (!ok.containsKey(key)) problems.add("new " + kind + ": " + key);
            }
            for (String key : ok.keySet()) {
                if (!keys.contains(key)) problems.add("stale allowlist entry " + kind + ": " + key);
            }
        });
        assertEquals(List.of(), problems,
                "a field keeps a StarlarkThread or a shared Throwable; remove it, or list it with the reason"
                        + " it is safe in isolation-allowlist.txt");
    }
}

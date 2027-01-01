package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * What a finished jar has to have, whichever Java builds it: run on the jar itself after it is packaged (the
 * execution {@code jar} of surefire in the {@code pom.xml}), and so by every build that makes a release. A
 * subclass checks the jar that bundles this one.
 */
public class JarCheck {

    /**
     * It holds the values of a thread ({@link ScopedState}) in scoped values from Java 25 on. The class for that
     * is in the jar, and finds the methods it calls by their names, also on the Java of this build.
     */
    @Test
    void theJarHasScopedValuesForJava25() throws Exception {
        String jar = System.getProperty("microproxy.jar");
        try (URLClassLoader alone = new URLClassLoader(new URL[] {Path.of(jar).toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> state = Class.forName("org.microproxy.impl.ScopedState", true, alone);
            assertSame(alone, state.getClassLoader());
            for (String kind : List.of("OnThreadLocal", "OnScopedValue")) {
                Constructor<?> made = Class.forName(state.getName() + "$" + kind, true, alone).getDeclaredConstructor();
                made.setAccessible(true);
                made.newInstance();
            }
            Method create = state.getDeclaredMethod("create");
            create.setAccessible(true);
            assertEquals(Runtime.version().feature() >= 25 ? "OnScopedValue" : "OnThreadLocal",
                    create.invoke(null).getClass().getSimpleName());
        }
    }
}

package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/**
 * What a finished jar has to have, whichever Java builds it: run on the jar itself after it is packaged (the
 * execution {@code jar} of surefire in the {@code pom.xml}), and so by every build that makes a release. A
 * subclass checks the jar that bundles this one.
 */
public class JarCheck {

    /**
     * It holds the values of a thread ({@link ScopedState}) in scoped values from Java 25 on, and does so with the
     * classes of the jar alone: both kinds are used here in all ways there are, on the Java of this build.
     */
    @Test
    void theJarHasScopedValuesForJava25() throws Exception {
        String jar = System.getProperty("microproxy.jar");
        try (URLClassLoader alone = new URLClassLoader(new URL[] {Path.of(jar).toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> type = Class.forName("org.microproxy.impl.ScopedState", true, alone);
            assertSame(alone, type.getClassLoader());
            for (String kind : List.of("OnThreadLocal", "OnScopedValue")) {
                var made = Class.forName(type.getName() + "$" + kind, true, alone).getDeclaredConstructor();
                made.setAccessible(true);
                use(type, made.newInstance());
            }
            Object created = method(type, "create").invoke(null);
            assertEquals(Runtime.version().feature() >= 25 ? "OnScopedValue" : "OnThreadLocal", created.getClass().getSimpleName());
            use(type, created);
        }
    }

    private static Method method(Class<?> type, String name, Class<?>... parameters) throws Exception {
        Method m = type.getDeclaredMethod(name, parameters);
        m.setAccessible(true);
        return m;
    }

    /** Gives {@code state}, of the class {@code type}, values in every way, and checks what is there meanwhile and after. */
    private static void use(Class<?> type, Object state) throws Exception {
        Class<?> within = Class.forName(type.getName() + "$Within", true, type.getClassLoader());
        Class<?> body = Class.forName(type.getName() + "$Body", true, type.getClassLoader());
        Class<?> step = Class.forName(type.getName() + "$Step", true, type.getClassLoader());
        Method orElse = method(type, "orElse", Object.class);
        Method with = method(type, "with", Object.class);
        Method given = method(type, "given", Supplier.class);
        Method and = method(within, "and", Supplier.class);
        Method call = method(within, "call", body);
        Method run = method(within, "run", step);
        List<Object> seen = new ArrayList<>();
        InvocationHandler look = (self, method, arguments) -> {
            seen.add(orElse.invoke(state, "none"));
            return "result";
        };
        Object aBody = Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {body}, look);
        Object aStep = Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {step}, (self, method, arguments) -> {
            look.invoke(self, method, arguments);
            return null;
        });
        Object inner = with.invoke(state, "inner");
        Object nested = Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {body}, (self, method, arguments) -> {
            look.invoke(self, method, arguments);
            assertEquals("result", call.invoke(inner, aBody));
            return look.invoke(self, method, arguments);
        });
        assertEquals("result", call.invoke(with.invoke(state, "outer"), nested));
        run.invoke(inner, aStep);
        Supplier<Object> more = () -> {
            try {
                return orElse.invoke(state, "none") + "+";
            } catch (ReflectiveOperationException e) {
                throw new AssertionError(e);
            }
        };
        assertEquals("result", call.invoke(and.invoke(inner, (Supplier<Object>) () -> {
            try {
                return given.invoke(state, more);
            } catch (ReflectiveOperationException e) {
                throw new AssertionError(e);
            }
        }), aBody));
        var here = within.getDeclaredField("HERE");
        here.setAccessible(true);
        assertEquals("result", call.invoke(here.get(null), aBody));
        run.invoke(here.get(null), aStep);
        assertEquals(List.of("outer", "inner", "outer", "inner", "inner+", "none", "none"), seen);
    }
}

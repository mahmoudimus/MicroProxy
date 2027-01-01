package org.microproxy.impl;

import java.lang.reflect.InvocationTargetException;
import java.util.concurrent.Callable;

/**
 * Runs something in a child task of a {@code StructuredTaskScope}, which has the scoped values of the thread that forks it. That
 * is a preview: called by reflection, so that the tests need no preview features, and as Java 21 and 25 have it.
 */
public final class StructuredChild {

    private StructuredChild() {}

    /** {@return what {@code task} does, run in a child of the calling thread} */
    public static <T> T call(Callable<T> task) throws Exception {
        Class<?> type = Class.forName("java.util.concurrent.StructuredTaskScope");
        try (AutoCloseable scope = (AutoCloseable) (type.isInterface() ? type.getMethod("open").invoke(null)
                : type.getConstructor().newInstance())) {
            Object child = type.getMethod("fork", Callable.class).invoke(scope, task);
            type.getMethod("join").invoke(scope);
            @SuppressWarnings("unchecked")
            T result = (T) Class.forName(type.getName() + "$Subtask").getMethod("get").invoke(child);
            return result;
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof Exception cause) throw cause;
            throw e;
        }
    }
}

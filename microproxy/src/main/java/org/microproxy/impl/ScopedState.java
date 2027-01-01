package org.microproxy.impl;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * A value that the calling thread has while it runs something, and not before or after: whose request it
 * serves, what it may connect to. It can only be given for the time of a call ({@link #call}, {@link
 * #with}), so none is left behind on a thread, however the call ends. Within it another value may be
 * given for the time of an inner call; the outer one is back after that. Other threads do not have the
 * value, those started within the call neither, nor the child tasks of a {@code StructuredTaskScope}, which
 * would inherit a scoped value: whoever hands work to one takes the value along.
 *
 * <p>Whoever reads it says what a thread without a value gets ({@link #orElse}, {@link #orNull}), or fails
 * there ({@link #get}). A value is never null: to have an inner call go without what an outer one has, give it a value
 * that says so.
 *
 * <p>From Java 25 on it is a {@code java.lang.ScopedValue}, before that a {@link ThreadLocal} that the
 * call which sets it also resets. There is one jar, compiled for Java 21, where {@code ScopedValue} is a
 * preview: so its methods are called through method handles. They are constants, which the JIT compiler
 * inlines as it does calls. (With a version of this class of its own for Java 25, in a multi-release jar,
 * whoever repackages the jar without that attribute of its manifest would lose it unnoticed, and tests, which
 * run on directories of classes, would never use it.)
 *
 * @param <T> what the value is
 */
abstract class ScopedState<T> {

    /** The first Java whose {@code ScopedValue} is final. */
    private static final int SCOPED_VALUES = 25;

    /** Something to run that has a result. */
    @FunctionalInterface
    interface Body<R, X extends Throwable> {
        R call() throws X;
    }

    /** Something to run. */
    @FunctionalInterface
    interface Step<X extends Throwable> {
        void run() throws X;
    }

    /** What something can be run with: it holds for that alone, on the thread that runs it. */
    interface Within {
        /** With nothing more than the calling thread has anyway. */
        Within HERE = new Within() {
            @Override
            public <R, X extends Throwable> R call(Body<R, X> body) throws X {
                return body.call();
            }

            @Override
            public <X extends Throwable> void run(Step<X> step) throws X {
                step.run();
            }
        };

        /** Runs {@code body}, and returns or throws what it does. */
        <R, X extends Throwable> R call(Body<R, X> body) throws X;

        /** Runs {@code step}, and throws what it does. */
        default <X extends Throwable> void run(Step<X> step) throws X {
            this.<Void, X>call(() -> {
                step.run();
                return null;
            });
        }

        /**
         * {@return what something can be run with that needs this and, within it, what {@code inner} gives}
         *
         * @param inner asked each time, once this holds
         */
        default Within and(Supplier<Within> inner) {
            Within outer = this;
            return new Within() {
                @Override
                public <R, X extends Throwable> R call(Body<R, X> body) throws X {
                    return outer.call(() -> inner.get().call(body));
                }
            };
        }
    }

    private ScopedState() {
    }

    /** {@return one that no thread has a value of yet} */
    static <T> ScopedState<T> create() {
        return Runtime.version().feature() >= SCOPED_VALUES ? new OnScopedValue<>() : new OnThreadLocal<>();
    }

    /**
     * Runs {@code body} with {@code value}, and returns or throws what it does.
     *
     * @param value not null
     */
    abstract <R, X extends Throwable> R call(T value, Body<R, X> body) throws X;

    /** {@return the calling thread's value, or {@code other} if it has none} */
    abstract T orElse(T other);

    /**
     * {@return the calling thread's value, or null if it has none} For who treats such a thread differently. If that has
     * fewer rules then, its own readers say so by their name ({@code ...OrNone}).
     */
    final T orNull() {
        return orElse(null);
    }

    /**
     * {@return the calling thread's value}
     *
     * @throws NoSuchElementException if it has none
     */
    final T get() {
        T value = orNull();
        if (value == null) throw new NoSuchElementException("the thread runs nothing that has this value");
        return value;
    }

    /** {@return what runs something with {@code value}, which is not null} */
    final Within with(T value) {
        Objects.requireNonNull(value);
        return new Within() {
            @Override
            public <R, X extends Throwable> R call(Body<R, X> body) throws X {
                return ScopedState.this.call(value, body);
            }
        };
    }

    /**
     * {@return what runs something with the value that {@code value} gives} It is asked as that begins, on the thread that
     * runs it. So what is made of the value a thread has is made of that thread's, and of the one it has then.
     */
    final Within given(Supplier<T> value) {
        return new Within() {
            @Override
            public <R, X extends Throwable> R call(Body<R, X> body) throws X {
                return ScopedState.this.call(value.get(), body);
            }
        };
    }

    /** Before Java 25. */
    static final class OnThreadLocal<T> extends ScopedState<T> {
        private final ThreadLocal<T> local = new ThreadLocal<>();

        @Override
        <R, X extends Throwable> R call(T value, Body<R, X> body) throws X {
            Objects.requireNonNull(value);
            T before = local.get();
            try {
                local.set(value);
                return body.call();
            } finally {
                if (before == null) local.remove();
                else local.set(before);
            }
        }

        @Override
        T orElse(T other) {
            T value = local.get();
            return value == null ? other : value;
        }
    }

    /** From Java 25 on. */
    static final class OnScopedValue<T> extends ScopedState<T> {
        /** What a thread without a binding has; no thread's. */
        private static final Task<?> NONE = new Task<>(null, null, null);

        /** {@code ScopedValue.newInstance()}. */
        private static final MethodHandle NEW;
        /** {@code ScopedValue.where(key, value).run(runnable)}. */
        private static final MethodHandle RUN;
        /** {@code key.orElse(other)}, whose {@code other} must not be null. */
        private static final MethodHandle OR_ELSE;

        static {
            try {
                Class<?> type = Class.forName("java.lang.ScopedValue");
                Class<?> carrier = Class.forName("java.lang.ScopedValue$Carrier");
                MethodHandles.Lookup lookup = MethodHandles.publicLookup();
                NEW = lookup.findStatic(type, "newInstance", MethodType.methodType(type))
                        .asType(MethodType.methodType(Object.class));
                MethodHandle where = lookup.findStatic(type, "where", MethodType.methodType(carrier, type, Object.class));
                MethodHandle run = lookup.findVirtual(carrier, "run", MethodType.methodType(void.class, Runnable.class));
                RUN = MethodHandles.collectArguments(run, 0, where)
                        .asType(MethodType.methodType(void.class, Object.class, Object.class, Runnable.class));
                OR_ELSE = lookup.findVirtual(type, "orElse", MethodType.methodType(Object.class, Object.class))
                        .asType(MethodType.methodType(Task.class, Object.class, Object.class));
            } catch (ReflectiveOperationException e) {
                // (Not a thread-local instead: whoever relies on scoped values would not know.)
                throw new ExceptionInInitializerError(e);
            }
        }

        private final Object key;

        OnScopedValue() {
            try {
                key = (Object) NEW.invokeExact();
            } catch (Throwable e) {
                throw ScopedState.<RuntimeException>thrown(e);
            }
        }

        @Override
        <R, X extends Throwable> R call(T value, Body<R, X> body) throws X {
            Objects.requireNonNull(value);
            // (Bound as a whole: a value without its thread would also be that of the thread's structured child tasks.)
            Task<R> task = new Task<>(Thread.currentThread(), value, body);
            try {
                RUN.invokeExact(key, (Object) task, (Runnable) task);
            } catch (Throwable e) {
                // (The body's, which are X or unchecked: a scoped value passes them on as they are.)
                throw ScopedState.<X>thrown(e);
            }
            return task.result;
        }

        @Override
        @SuppressWarnings("unchecked") // (Only call binds the key, to a T.)
        T orElse(T other) {
            Task<?> task;
            try {
                task = (Task<?>) OR_ELSE.invokeExact(key, (Object) NONE);
            } catch (Throwable e) {
                throw ScopedState.<RuntimeException>thrown(e);
            }
            return task.thread == Thread.currentThread() ? (T) task.value : other;
        }
    }

    /**
     * A body as the {@link Runnable} that a scoped value runs (the interface for what has a result has no name on Java 21),
     * with what it is run with, and the thread that has that.
     */
    private static final class Task<R> implements Runnable {
        private final Thread thread;
        private final Object value;
        private final Body<R, ?> body;
        private R result;

        Task(Thread thread, Object value, Body<R, ?> body) {
            this.thread = thread;
            this.value = value;
            this.body = body;
        }

        @Override
        public void run() {
            try {
                result = body.call();
            } catch (Throwable e) {
                throw ScopedState.<RuntimeException>thrown(e);
            }
        }
    }

    /** Throws {@code e} as it is, whatever the compiler takes it for. */
    @SuppressWarnings("unchecked")
    private static <X extends Throwable> X thrown(Throwable e) throws X {
        throw (X) e;
    }
}

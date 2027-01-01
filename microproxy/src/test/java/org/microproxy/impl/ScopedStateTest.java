package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/** A value that a thread has for the time of a call ({@link ScopedState}), and neither before, after nor elsewhere. */
class ScopedStateTest {

    /** Both kinds, whichever this Java uses: {@code ScopedValue} is there on Java 21 too, as a preview that only the compiler refuses. */
    static Stream<ScopedState<String>> kinds() {
        return Stream.of(new ScopedState.OnThreadLocal<>(), new ScopedState.OnScopedValue<>());
    }

    /** The tests run on a directory of classes, as an IDE does; the jars have {@link JarCheck}. */
    @Test
    void fromJava25OnItIsAScopedValue() {
        boolean scoped = Runtime.version().feature() >= 25;
        ScopedState<String> state = ScopedState.create();
        assertSame(scoped ? ScopedState.OnScopedValue.class : ScopedState.OnThreadLocal.class, state.getClass());
        // And the value is one of the JDK's: its frames are below what runs.
        List<String> callers = state.call("a", () -> StackWalker.getInstance().walk(f -> f.map(StackWalker.StackFrame::getClassName).toList()));
        assertEquals(scoped, callers.contains("java.lang.ScopedValue$Carrier"), callers::toString);
    }

    @ParameterizedTest
    @MethodSource("kinds")
    void aThreadWithoutAValueIsToldApart(ScopedState<String> state) {
        assertEquals("other", state.orElse("other"));
        assertNull(state.orElse(null));
        assertThrows(NoSuchElementException.class, state::get);
        // Nor can one be given that would look like none, which leaves an outer one in force.
        state.with("outer").run(() -> {
            assertThrows(NullPointerException.class, () -> state.with(null));
            assertThrows(NullPointerException.class, () -> state.call(null, () -> "ran"));
            assertEquals("outer", state.get());
        });
    }

    @ParameterizedTest
    @MethodSource("kinds")
    void anInnerValueHoldsForItsCallAlone(ScopedState<String> state) {
        List<String> seen = new ArrayList<>();
        String result = state.call("outer", () -> {
            seen.add(state.get());
            state.with("inner").run(() -> {
                seen.add(state.get());
                state.with("innermost").run(() -> seen.add(state.get()));
                seen.add(state.orElse("none"));
            });
            seen.add(state.get());
            return "result";
        });
        assertEquals("result", result);
        assertEquals(List.of("outer", "inner", "innermost", "inner", "outer"), seen);
        assertNull(state.orElse(null));
        assertNull(state.call("a", () -> null), "a result may be null");
    }

    /** Whatever a call ends with comes out as it is, and the value is as it was before. */
    @ParameterizedTest
    @MethodSource("kinds")
    void aFailureComesOutAsItIsAndLeavesNothing(ScopedState<String> state) {
        for (Throwable failure : List.of(new IOException("checked"), new IllegalStateException("unchecked"), new AssertionError("error"),
                new InterruptedException("another checked"), new OutOfMemoryError("made up"))) {
            state.with("outer").run(() -> {
                Throwable thrown = assertThrows(Throwable.class, () -> state.with("inner").run(() -> {
                    throw failure;
                }));
                assertSame(failure, thrown);
                assertNull(thrown.getCause());
                assertEquals("outer", state.get());
            });
            assertSame(failure, assertThrows(Throwable.class, () -> state.call("a", () -> {
                throw failure;
            })));
            assertNull(state.orElse(null), failure::toString);
        }
        // (The compiler knows which checked ones: this has to be caught.)
        try {
            state.with("a").run(() -> {
                throw new IOException("declared");
            });
        } catch (IOException e) {
            assertEquals("declared", e.getMessage());
        }
    }

    /** A stack that is used up ends the calls in the middle of anything. */
    @ParameterizedTest
    @MethodSource("kinds")
    void aStackOverflowLeavesNothing(ScopedState<String> state) throws Exception {
        CompletableFuture<String> after = new CompletableFuture<>();
        Thread.ofPlatform().daemon().start(() -> {
            try {
                state.with("outer").run(() -> {
                    assertThrows(StackOverflowError.class, () -> deeper(state, 0));
                    assertEquals("outer", state.get());
                });
                after.complete(state.orElse("none"));
            } catch (Throwable e) {
                after.completeExceptionally(e);
            }
        });
        assertEquals("none", after.get(30, TimeUnit.SECONDS));
    }

    private static int deeper(ScopedState<String> state, int depth) {
        return state.call("depth " + depth, () -> deeper(state, depth + 1)) + 1;
    }

    @ParameterizedTest
    @MethodSource("kinds")
    void otherThreadsDoNotHaveIt(ScopedState<String> state) throws Exception {
        for (Thread.Builder kind : List.of(Thread.ofVirtual(), Thread.ofPlatform().daemon())) {
            CompletableFuture<String> other = new CompletableFuture<>();
            CompletableFuture<String> taken = new CompletableFuture<>();
            state.with("mine").run(() -> {
                ScopedState.Within along = state.with(state.get());
                kind.start(() -> {
                    other.complete(state.orElse("none"));
                    taken.complete(along.call(state::get));
                }).join();
            });
            assertEquals("none", other.get(30, TimeUnit.SECONDS));
            assertEquals("mine", taken.get(30, TimeUnit.SECONDS), "unless it is taken along");
        }
    }

    /** Nor does a child task of a structured scope, which has the scoped values of its parent otherwise. */
    @ParameterizedTest
    @MethodSource("kinds")
    void aStructuredChildDoesNotHaveIt(ScopedState<String> state) throws Exception {
        state.with("parent's").run(() -> {
            ScopedState.Within along = state.with(state.get());
            assertEquals("none", StructuredChild.call(() -> state.orElse("none")));
            // It may have one of its own, which its own children do not have either, and none after that.
            assertEquals(List.of("parent's", "child's", "none", "child's", "none"), StructuredChild.call(() -> {
                List<String> seen = new ArrayList<>();
                seen.add(along.call(state::get));
                state.with("child's").run(() -> {
                    seen.add(state.get());
                    seen.add(StructuredChild.call(() -> state.orElse("none")));
                    seen.add(state.get());
                });
                seen.add(state.orElse("none"));
                return seen;
            }));
            assertEquals("parent's", state.get());
        });
    }

    /** A thread that is used again starts without what it had before, also after a failure. */
    @ParameterizedTest
    @MethodSource("kinds")
    void aPooledThreadKeepsNothing(ScopedState<String> state) throws Exception {
        try (ExecutorService one = Executors.newSingleThreadExecutor(Thread.ofPlatform().daemon().factory())) {
            one.submit(() -> state.call("first", state::get)).get(30, TimeUnit.SECONDS);
            assertEquals("none", one.submit(() -> state.orElse("none")).get(30, TimeUnit.SECONDS));
            one.submit(() -> assertThrows(IOException.class, () -> state.with("second").run(() -> {
                throw new IOException("ended");
            }))).get(30, TimeUnit.SECONDS);
            assertEquals("none", one.submit(() -> state.orElse("none")).get(30, TimeUnit.SECONDS));
        }
    }

    /** Many at a time, moved from carrier to carrier in the middle of it. */
    @ParameterizedTest
    @MethodSource("kinds")
    void eachThreadHasItsOwn(ScopedState<String> state) throws Exception {
        int threads = 200;
        CyclicBarrier together = new CyclicBarrier(threads);
        List<CompletableFuture<Void>> done = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            String mine = "thread " + i;
            CompletableFuture<Void> end = new CompletableFuture<>();
            done.add(end);
            Thread.ofVirtual().start(() -> {
                try {
                    state.with(mine).run(() -> {
                        for (int round = 0; round < 5; round++) {
                            together.await(30, TimeUnit.SECONDS);
                            assertEquals(mine, state.get());
                            int r = round;
                            state.with(mine + " in " + r).run(() -> {
                                together.await(30, TimeUnit.SECONDS);
                                assertEquals(mine + " in " + r, state.get());
                            });
                        }
                    });
                    assertNull(state.orElse(null));
                    end.complete(null);
                } catch (Throwable e) {
                    end.completeExceptionally(e);
                }
            });
        }
        for (CompletableFuture<Void> end : done) end.get(60, TimeUnit.SECONDS);
    }

    /** A value made of the thread's own is made as its call begins, where that is. */
    @ParameterizedTest
    @MethodSource("kinds")
    void aGivenValueIsAskedForWhereItIsUsed(ScopedState<String> state) {
        ScopedState.Within more = state.call("where it was made", () -> state.given(() -> state.orElse("none") + "+"));
        assertEquals("none+", more.call(state::get));
        assertEquals("here+", state.call("here", () -> more.call(state::get)));
        assertEquals("none++", more.and(() -> more).call(state::get));
        assertThrows(NullPointerException.class, () -> state.given(() -> null).run(() -> assertTrue(false, "ran without it")));
        assertNull(state.orElse(null));
    }

    @ParameterizedTest
    @MethodSource("kinds")
    void oneWithinAnother(ScopedState<String> state) {
        ScopedState<String> second = ScopedState.create();
        ScopedState.Within both = state.with("a").and(() -> second.with(state.get() + " and b"));
        for (int i = 0; i < 2; i++) assertEquals("a and b, a", both.call(() -> second.get() + ", " + state.get()));
        assertNull(state.orElse(null));
        assertNull(second.orElse(null));
        // What the inner one cannot be made of ends it all.
        assertThrows(IllegalStateException.class, () -> state.with("a").and(() -> {
            throw new IllegalStateException();
        }).run(() -> assertTrue(false, "ran without it")));
        assertNull(state.orElse(null));
        assertEquals("none", ScopedState.Within.HERE.call(() -> state.orElse("none")));
    }
}

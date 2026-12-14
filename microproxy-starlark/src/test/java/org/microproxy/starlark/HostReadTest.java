package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;

/**
 * Host code reads script values after the call that made them returned ({@link
 * StarlarkScript#read}, {@link StarlarkScript#truth}); and no evaluation stays {@linkplain
 * StarlarkThread#current() current} on the Java thread after a hook, however it ended.
 */
class HostReadTest {

    private static final String STRUCTS = """
            load("@stdlib//larky", "larky")

            def _never():
                fail("boom")

            FALSY = larky.struct(__bool__ = lambda: False)
            EMPTY = larky.struct(__len__ = lambda: 0)
            BROKEN = larky.struct(__bool__ = _never)

            def falsy(req):
                return FALSY

            def truthy(req):
                return larky.struct(__len__ = lambda: 3)

            def wrong_arity():
                return len(1, 2)

            def wrong_type():
                return "a".startswith(1)

            def wrong_call():
                return falsy()
            """;

    private static StarlarkScript compile(String source) throws Exception {
        return StarlarkScript.compile(source, "host.star", StarlarkScript.Limits.DEFAULT, Map.of());
    }

    /** Runs {@code body} on a new Java thread, where nothing ran Starlark before. */
    private static void onFreshThread(Executable body) throws Exception {
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread t = new Thread(() -> {
            try {
                assertNull(StarlarkThread.current());
                body.execute();
            } catch (Throwable e) {
                failure.set(e);
            }
        });
        t.start();
        t.join();
        if (failure.get() != null) throw new AssertionError(failure.get());
    }

    @Test
    void theTruthOfAHooksResultRunsItsDunderMethodsInAHostRead() throws Exception {
        StarlarkScript s = compile(STRUCTS);
        onFreshThread(() -> {
            try (Mutability mu = Mutability.create("request")) {
                Object falsy = s.call("falsy", mu, "req");
                // outside an evaluation the struct fails closed ...
                assertThrows(IllegalStateException.class,
                        () -> org.microproxy.thirdparty.starlark.eval.Starlark.truth(falsy));
                // ... and the host reads it through the script
                assertFalse(s.truth(falsy));
                assertTrue(s.truth(s.call("truthy", mu, "req")));
                assertFalse(s.truth(s.global("EMPTY")));
                assertTrue(s.truth(Boolean.TRUE));
                // values whose truth runs no script code
                assertFalse(s.truth(org.microproxy.thirdparty.starlark.eval.Starlark.NONE));
                assertFalse(s.truth(""));
                assertTrue(s.truth("x"));
                assertFalse(s.truth(org.microproxy.thirdparty.starlark.eval.StarlarkInt.of(0)));
                assertTrue(s.truth(org.microproxy.thirdparty.starlark.eval.StarlarkInt.of(7)));
                assertNull(StarlarkThread.current());
            }
        });
    }

    @Test
    void aFailingDunderMethodIsAnEvalExceptionForTheHost() throws Exception {
        StarlarkScript s = compile(STRUCTS);
        EvalException e = assertThrows(EvalException.class, () -> s.truth(s.global("BROKEN")));
        assertTrue(e.getMessage().contains("boom"), e.getMessage());
        assertNull(StarlarkThread.current());
    }

    @Test
    void authenticateEveryRequestReadsAStructsTruthAndFailsClosed() throws Exception {
        String hook = """
                def authenticate(req, ctx):
                    return True
                """;
        assertFalse(ScriptedProxy.builder(STRUCTS + hook + "AUTHENTICATE_EVERY_REQUEST = FALSY\n", "auth.star")
                .build().authenticateEveryRequest());
        assertTrue(ScriptedProxy.builder(STRUCTS + hook
                        + "AUTHENTICATE_EVERY_REQUEST = larky.struct(__len__ = lambda: 1)\n", "auth.star")
                .build().authenticateEveryRequest());
        // a value whose truth cannot be read does not turn authentication off
        assertTrue(ScriptedProxy.builder(STRUCTS + hook + "AUTHENTICATE_EVERY_REQUEST = BROKEN\n", "auth.star")
                .build().authenticateEveryRequest());
    }

    /**
     * An {@code upstream} result that is not a list but iterates (a struct with {@code __len__} and
     * {@code __getitem__}) runs its callbacks after the hook returned: the host iterates it in an
     * evaluation of its own instead of letting an IllegalStateException escape the proxy's lookup.
     */
    @Test
    void anIterableUpstreamResultIsReadInAnEvaluation() throws Exception {
        String hooks = """
                ROUTES = ["DIRECT"]

                def upstream(req, ctx):
                    if req.path == "/broken":
                        return larky.struct(__len__ = lambda: 1, __getitem__ = lambda i: _never())
                    return larky.struct(__len__ = lambda: len(ROUTES), __getitem__ = lambda i: ROUTES[i])
                """;
        ScriptedProxy proxy = ScriptedProxy.builder(STRUCTS + hooks, "upstream.star").build();
        onFreshThread(() -> {
            java.util.Queue<org.microproxy.ChainedProxy> routes = new java.util.ArrayDeque<>();
            proxy.lookupChainedProxies(new org.microproxy.http.DefaultFullHttpRequest(
                    org.microproxy.http.HttpVersion.HTTP_1_1, org.microproxy.http.HttpMethod.GET, "/"),
                    routes, new org.microproxy.ClientDetails());
            assertEquals(1, routes.size());
            assertSame(org.microproxy.ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, routes.peek());
            assertNull(StarlarkThread.current());
            // a failing callback is a failed hook: no routes, no exception out of the lookup
            routes.clear();
            proxy.lookupChainedProxies(new org.microproxy.http.DefaultFullHttpRequest(
                    org.microproxy.http.HttpVersion.HTTP_1_1, org.microproxy.http.HttpMethod.GET, "/broken"),
                    routes, new org.microproxy.ClientDetails());
            assertTrue(routes.isEmpty(), routes.toString());
            assertNull(StarlarkThread.current());
        });
    }

    /**
     * An argument error pushes the callee's frame to name it in the stack; the hook's entry point
     * still leaves no evaluation current on the Java thread (a pooled worker that serves other
     * connections next).
     */
    @Test
    void aHookThatFailsBindingArgumentsLeavesNoEvaluationCurrent() throws Exception {
        StarlarkScript s = compile(STRUCTS);
        onFreshThread(() -> {
            for (String hook : new String[] {"wrong_arity", "wrong_type", "wrong_call"}) {
                try (Mutability mu = Mutability.create("request")) {
                    EvalException e = assertThrows(EvalException.class, () -> s.call(hook, mu));
                    assertNull(StarlarkThread.current(), hook + ": " + e.getMessageWithStack());
                }
            }
        });
    }

    /** An evaluation entered on top of another one restores it when it ends. */
    @Test
    void entriesNestAndRestoreTheOuterEvaluation() throws Exception {
        StarlarkScript s = compile(STRUCTS);
        try (Mutability mu = Mutability.create("outer")) {
            StarlarkThread outer = StarlarkThread.createTransient(mu,
                    org.microproxy.thirdparty.starlark.eval.StarlarkSemantics.DEFAULT);
            try (StarlarkThread.Entry ignored = StarlarkThread.enter(outer)) {
                assertFalse(s.truth(s.global("FALSY")));
                assertThrows(EvalException.class, () -> s.call("wrong_arity", mu));
                assertSame(outer, StarlarkThread.current());
            }
        }
        assertNull(StarlarkThread.current());
    }

    @Test
    void anEntryIsClosedOnTheJavaThreadThatEnteredIt() throws Exception {
        try (Mutability mu = Mutability.create("entry")) {
            StarlarkThread thread = StarlarkThread.createTransient(mu,
                    org.microproxy.thirdparty.starlark.eval.StarlarkSemantics.DEFAULT);
            StarlarkThread.Entry entry = StarlarkThread.enter(thread);
            try {
                AtomicReference<Throwable> failure = new AtomicReference<>();
                Thread other = new Thread(() -> {
                    try {
                        entry.close();
                    } catch (Throwable e) {
                        failure.set(e);
                    }
                });
                other.start();
                other.join();
                assertEquals(IllegalStateException.class, failure.get().getClass());
                assertSame(thread, StarlarkThread.current());
            } finally {
                entry.close();
            }
        }
        assertNull(StarlarkThread.current());
    }
}

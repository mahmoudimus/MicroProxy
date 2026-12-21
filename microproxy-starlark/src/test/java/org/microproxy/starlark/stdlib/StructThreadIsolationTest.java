package org.microproxy.starlark.stdlib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.starlark.StarlarkScript;
import org.microproxy.thirdparty.larky.modules.types.LarkyObject;
import org.microproxy.thirdparty.larky.modules.types.Property;
import org.microproxy.thirdparty.larky.modules.types.structs.SimpleStruct;
import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Module;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkCallable;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;
import org.microproxy.thirdparty.starlark.eval.Tuple;

/**
 * A struct created by an evaluation must not run its callbacks (property getters, {@code
 * __getattr__}, {@code __str__}, {@code __eq__}, {@code __hash__}) on that evaluation's thread once
 * it has finished: without an active evaluation they fail closed, and {@link StarlarkScript#read}
 * runs them in an evaluation of its own (starlarky #849 and #901, adapted: MicroProxy's host-read
 * helper is {@code StarlarkScript.read}, its current evaluation {@code StarlarkThread.current()}).
 */
class StructThreadIsolationTest {

    private static final String SCRIPT = String.join("\n",
            "load('@stdlib//larky', 'larky')",
            "def _body():",
            "    return [1, 2]",
            "def _str():",
            "    return 'struct-as-string'",
            "def _getattr(name):",
            "    return 'attr:' + name",
            "def _eq(other):",
            "    return True",
            "def _hash():",
            "    return 7",
            "S = larky.mutablestruct(",
            "    body = larky.property(_body),",
            "    headers = {'a': 'b'},",
            "    __str__ = _str,",
            "    __getattr__ = _getattr)",
            "A = larky.struct(__eq__ = _eq, __hash__ = _hash)",
            "B = larky.struct(__eq__ = _eq, __hash__ = _hash)",
            "D = {A: 1}",
            "");

    @BeforeEach
    void noEvaluationIsCurrent() {
        assertNull(StarlarkThread.current());
    }

    private static StarlarkScript compile(String source, long maxSteps) throws Exception {
        return StarlarkScript.compile(source, "isolation.star",
                // (Not the default time: on a slow machine it would be over before the steps are.)
                new StarlarkScript.Limits(maxSteps, Duration.ofMinutes(5)), Map.of());
    }

    @Test
    void afterTheEvaluationValuesFailClosedWithoutTheHelper() throws Exception {
        Module module = StdlibEval.exec("isolation.star", SCRIPT);
        LarkyObject s = (LarkyObject) module.getGlobal("S");

        IllegalStateException property =
                assertThrows(IllegalStateException.class, () -> s.getField("body", null));
        assertTrue(property.getMessage().contains("no Starlark evaluation is active"), property.getMessage());
        // a __getattr__ is not run on the finished evaluation's thread either
        assertThrows(IllegalStateException.class, () -> s.getField("missing", null));
        assertThrows(IllegalStateException.class, () -> Starlark.str(s, StarlarkSemantics.DEFAULT));
        // plain fields need no thread
        assertInstanceOf(Dict.class, s.getField("headers", null));

        // __eq__ and __hash__ (here through a dict lookup) have no thread parameter either
        Dict<Object, Object> d = Dict.cast(module.getGlobal("D"), Object.class, Object.class, "D");
        Object b = module.getGlobal("B");
        assertThrows(IllegalStateException.class, () -> d.get(b));
        assertThrows(IllegalStateException.class, b::hashCode);
    }

    @Test
    void objectsWithoutEqCompareByIdentityAfterTheEvaluation() throws Exception {
        Module module = StdlibEval.exec("objects.star", String.join("\n",
                "P = type('P', (object,), {})",
                "E = type('E', (object,), {'__eq__': lambda self, other: True})",
                "p1 = P()",
                "p2 = P()",
                "e1 = E()",
                "e2 = E()",
                ""));
        Object p1 = module.getGlobal("p1");
        // no __eq__ to run, so no evaluation is needed: a host collection can compare them
        assertFalse(p1.equals(module.getGlobal("p2")));
        assertTrue(p1.equals(p1));
        // an __eq__ still needs an evaluation, and fails closed without one
        Object e1 = module.getGlobal("e1");
        assertThrows(IllegalStateException.class, () -> e1.equals(module.getGlobal("e2")));
    }

    @Test
    void throughTheHelperTheyRunInAnEvaluationOfTheirOwn() throws Exception {
        StarlarkScript script = compile(SCRIPT, StarlarkScript.Limits.DEFAULT.maxSteps());
        LarkyObject s = (LarkyObject) script.global("S");

        assertEquals("struct-as-string", script.read(t -> Starlark.str(s, t.getSemantics())));
        assertEquals("attr:missing", script.read(t -> s.getField("missing", t)));
        assertEquals("[1, 2]", script.read(t -> s.getField("body", t)).toString());
        assertEquals("[1, 2]", script.read(t -> s.getField("body", null)).toString());
        assertInstanceOf(Dict.class, script.read(t -> s.getField("headers", null)));

        Dict<Object, Object> d = Dict.cast(script.global("D"), Object.class, Object.class, "D");
        assertEquals(StarlarkInt.of(1), script.read(t -> d.get(script.global("B"))));
        assertNull(StarlarkThread.current());
    }

    @Test
    void aLoopingGetterStopsAtTheEvaluationsStepLimit() throws Exception {
        // made by a call rather than at the top level: a script's top level reads the properties of
        // the structs it leaves in its globals (for their static types), which would spin there
        StarlarkScript script = compile(String.join("\n",
                "load('@stdlib//larky', 'larky')",
                "def _spin():",
                "    for i in range(10000000):",
                "        pass",
                "    return 1",
                "def make():",
                "    return larky.mutablestruct(spin = larky.property(_spin))",
                ""), 2_000_000L);
        LarkyObject s;
        try (Mutability mu = Mutability.create("make")) {
            s = (LarkyObject) script.call("make", mu);
        }
        // an EvalException, not the RuntimeException the struct wraps it in
        EvalException e = assertThrows(EvalException.class, () -> script.read(t -> s.getField("spin", t)));
        assertTrue(e.getMessage().contains("too many steps"), e.getMessage());
        assertNull(StarlarkThread.current());
    }

    @Test
    void propertySetChecksItsArgumentsWithoutShowingJava() throws Exception {
        Module module = StdlibEval.exec("property.star", String.join("\n",
                "load('@stdlib//larky', 'larky')",
                "seen = []",
                "p = larky.property(lambda: 41, lambda v: seen.append(v))",
                "p.set(5)",
                "got = seen[0]",
                ""));
        assertEquals(StarlarkInt.of(5), module.getGlobal("got"));

        EvalException e = assertThrows(EvalException.class, () -> StdlibEval.exec("property.star",
                "load('@stdlib//larky', 'larky')\n"
                        + "p = larky.property(lambda: 41, lambda v: None)\n"
                        + "p.set()\n"));
        assertEquals("set() missing 1 required positional argument: val", e.getMessage());
    }

    /** A callable that records the threads it ran on, and the current evaluation then. */
    private static final class Probe implements StarlarkCallable {
        final List<StarlarkThread> threads = new ArrayList<>();
        final List<StarlarkThread> current = new ArrayList<>();

        @Override
        public String getName() {
            return "probe";
        }

        @Override
        public Object call(StarlarkThread thread, Tuple args, Dict<String, Object> kwargs) {
            threads.add(thread);
            current.add(StarlarkThread.current());
            return "probed";
        }
    }

    @Test
    void callbacksDoNotSeeTheThreadThatCreatedTheStruct() throws Exception {
        Probe probe = new Probe();
        StarlarkThread creator;
        SimpleStruct struct;
        try (Mutability mu = Mutability.create("creator")) {
            creator = StarlarkThread.createTransient(mu, StarlarkSemantics.DEFAULT);
            struct = SimpleStruct.mutable(
                    Dict.<String, Object>builder()
                            .put("body", Property.builder().fget(probe).build())
                            .put("__getattr__", probe)
                            .put("__str__", probe)
                            .build(mu),
                    creator);
        }
        // the creating evaluation is over (its Mutability is closed); the struct fails closed
        assertThrows(IllegalStateException.class, () -> struct.getField("body", null));
        assertTrue(probe.threads.isEmpty());

        StarlarkScript host = compile("x = 1\n", StarlarkScript.Limits.DEFAULT.maxSteps());
        assertEquals("probed", host.read(t -> struct.getField("body", null)));
        assertEquals("probed", host.read(t -> struct.getField("other", null)));
        assertEquals("probed", host.read(t -> Starlark.str(struct, t.getSemantics())));
        assertEquals(3, probe.threads.size());
        for (StarlarkThread t : probe.threads) {
            assertNotSame(creator, t);
        }
        assertNotSame(probe.threads.get(0), probe.threads.get(1));
        for (int i = 0; i < probe.threads.size(); i++) {
            assertSame(probe.threads.get(i), probe.current.get(i));
        }
    }
}

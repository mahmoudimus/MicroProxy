package org.microproxy.thirdparty.larky.modules.types.results;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;

/** How {@link Error#withThread} turns an unchecked exception into an error message. */
class ErrorTest {

    private static Starlark.UncheckedEvalException unchecked(RuntimeException cause) {
        StarlarkThread thread = StarlarkThread.createTransient(Mutability.create("test"), StarlarkSemantics.DEFAULT);
        return new Starlark.UncheckedEvalException(cause, thread) {};
    }

    @Test
    void usesTheCausesMessage() {
        Error error = Error.withThread(unchecked(new IllegalStateException("bad state")), null);
        assertEquals("bad state", error.getMessage());
    }

    @Test
    void causeWithoutMessageNamesItsClass() {
        Error error = Error.withThread(unchecked(new NullPointerException()), null);
        assertTrue(error.getMessage().startsWith("NullPointerException thrown during Starlark evaluation"),
                error.getMessage());
        assertInstanceOf(NullPointerException.class, error.getCause());
    }
}

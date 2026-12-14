package org.microproxy.thirdparty.starlark.eval;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * MicroProxy: {@link StarlarkThread#chargeSteps}, which native loops (starlarky 1.4.1's multidict
 * and urllib request) charge their work through, fails as the interpreter's step check does and
 * records the budget that ran out.
 */
class StarlarkThreadChargeStepsTest {

    private static StarlarkThread thread(Mutability mu) {
        return StarlarkThread.createTransient(mu, StarlarkSemantics.DEFAULT);
    }

    @Test
    void stepsWithinTheLimitAreCounted() throws Exception {
        try (Mutability mu = Mutability.create("test")) {
            StarlarkThread thread = thread(mu);
            thread.setMaxExecutionSteps(100);
            thread.chargeSteps(40);
            thread.chargeSteps(0);
            assertEquals(40, thread.getExecutedSteps());
            assertNull(thread.exceededBudget());
        }
    }

    @Test
    void stepsPastTheLimitSpendTheRestAndReportSteps() throws Exception {
        try (Mutability mu = Mutability.create("test")) {
            StarlarkThread thread = thread(mu);
            thread.setMaxExecutionSteps(100);
            thread.chargeSteps(30);
            EvalException e = assertThrows(EvalException.class, () -> thread.chargeSteps(70));
            assertTrue(e.getMessage().contains("too many steps"), e.getMessage());
            assertEquals(100, thread.getExecutedSteps());
            assertEquals(StarlarkThread.Budget.STEPS, thread.exceededBudget());
            // and every later charge fails too, even of no steps
            assertThrows(EvalException.class, () -> thread.chargeSteps(0));
        }
    }

    @Test
    void aThreadPastItsAllocationBudgetFailsWithMemory() throws Exception {
        try (Mutability mu = Mutability.create("test")) {
            StarlarkThread thread = thread(mu);
            thread.setMaxExecutionSteps(1_000_000);
            thread.setMaxAllocatedBytes(1000);
            // code that cannot throw went past the budget; the next native step must stop
            thread.allocateLater(2000);
            EvalException e = assertThrows(EvalException.class, () -> thread.chargeSteps(1));
            assertTrue(e.getMessage().contains("memory budget exceeded"), e.getMessage());
            assertEquals(StarlarkThread.Budget.MEMORY, thread.exceededBudget());
        }
    }

    @Test
    void aThreadPastItsDeadlineFailsWithTime() throws Exception {
        try (Mutability mu = Mutability.create("test")) {
            StarlarkThread thread = thread(mu);
            thread.setDeadlineNanos(System.nanoTime() - 1);
            EvalException e = assertThrows(EvalException.class, () -> thread.chargeSteps(1));
            assertTrue(e.getMessage().contains("past expiration date"), e.getMessage());
            assertEquals(StarlarkThread.Budget.TIME, thread.exceededBudget());
            assertThrows(EvalException.class, () -> thread.chargeSteps(0));
        }
    }

    @Test
    void aNegativeCountIsRejected() throws Exception {
        try (Mutability mu = Mutability.create("test")) {
            StarlarkThread thread = thread(mu);
            assertThrows(IllegalArgumentException.class, () -> thread.chargeSteps(-1));
        }
    }
}

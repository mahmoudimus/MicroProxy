package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** An assertion that fails on a thread of a test's own fails the test ({@link UnseenAssertions}). */
class UnseenAssertionsTest {

    private static Thread.Builder thread(boolean virtual) {
        return (virtual ? Thread.ofVirtual() : Thread.ofPlatform()).name("another");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anAssertionOnAnotherThreadIsSeen(boolean virtual) throws Exception {
        thread(virtual).start(() -> assertEquals(1, 2)).join();
        AssertionError seen = assertThrows(AssertionError.class, UnseenAssertions::check);
        assertEquals("on the thread \"another\", thrown during UnseenAssertionsTest.anAssertionOnAnotherThreadIsSeen:"
                + " expected: <1> but was: <2>", seen.getMessage());
        assertTrue(Arrays.stream(seen.getStackTrace())
                .anyMatch(f -> f.getClassName().equals(UnseenAssertionsTest.class.getName())), "its own stack");
        UnseenAssertions.check(); // (told once)
    }

    /** The test that it fails is not to be taken for the one at fault. */
    @Test
    void aLateOneNamesTheTestItCameAfter() throws Exception {
        UnseenAssertions.now("ATest.before", false);
        try {
            thread(false).start(() -> assertEquals(1, 2)).join();
            thread(true).start(() -> assertEquals(3, 4)).join();
        } finally {
            UnseenAssertions.now("UnseenAssertionsTest.aLateOneNamesTheTestItCameAfter", true);
        }
        AssertionError seen = assertThrows(AssertionError.class, UnseenAssertions::check);
        assertEquals("on the thread \"another\", thrown after ATest.before: expected: <1> but was: <2>", seen.getMessage());
        assertEquals("on the thread \"another\", thrown after ATest.before: expected: <3> but was: <4>",
                seen.getSuppressed()[0].getMessage());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void whatFailsOnPurposeIsNot(boolean virtual) throws Exception {
        thread(virtual).start(() -> {
            throw new AssertionError("on purpose");
        }).join();
        UnseenAssertions.check();
    }

    /** A handler that was there before gets every exception, and one that a test sets for itself is alone. */
    @Test
    void otherHandlersKeepWorking() throws Exception {
        Thread.UncaughtExceptionHandler found = Thread.getDefaultUncaughtExceptionHandler();
        List<Throwable> told = new ArrayList<>();
        try {
            Thread.setDefaultUncaughtExceptionHandler((t, e) -> told.add(e));
            thread(false).start(() -> assertEquals(1, 2)).join();
            assertEquals(1, told.size());
            UnseenAssertions.check(); // (the test's own handler had it)
            UnseenAssertions.install();
            thread(true).start(() -> assertEquals(3, 4)).join();
            assertEquals(2, told.size());
            assertSame(told.getLast(), assertThrows(AssertionError.class, UnseenAssertions::check).getCause());
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(found);
        }
    }
}

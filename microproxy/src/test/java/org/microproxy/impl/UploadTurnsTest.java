package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** Whose turn it is, and when a request is overdue, by a clock of the test's. */
class UploadTurnsTest {

    private static final long MILLI = 1_000_000;
    /** (A clock that passes the largest value, as {@link System#nanoTime()} may.) */
    private static final long START = Long.MAX_VALUE - 700 * MILLI;
    private final UploadTurns turns = new UploadTurns(START, START);

    private static long at(long millis) {
        return START + millis * MILLI;
    }

    @Test
    void anUnfinishedRequestIsOverdueAfterThreeSeconds() {
        assertFalse(turns.overdue(at(2999)));
        assertTrue(turns.overdue(at(3000)));
    }

    /** Whatever the client sends meanwhile, and whoever is the one to go on. */
    @Test
    void piecesChangeNothingOfThat() {
        for (int i = 0; i < 2900; i += 100) {
            turns.servers(at(i));
            turns.clients(at(i + 50));
        }
        assertFalse(turns.overdue(at(2999)));
        assertTrue(turns.overdue(at(3000)));
        turns.servers(at(3100));
        assertTrue(turns.overdue(at(3100)));
        assertTrue(turns.overdue(at(60_000)));
    }

    @Test
    void aWholeRequestIsNot() {
        turns.whole(at(2999));
        assertFalse(turns.overdue(at(2999)));
        assertFalse(turns.overdue(at(3000)));
        assertFalse(turns.overdue(at(60_000)));
    }

    /** For a second after an end that came late, the server's may have crossed it. */
    @Test
    void butItMayHaveCrossedTheServersEnd() {
        turns.whole(at(3000));
        assertTrue(turns.overdue(at(3000)));
        assertTrue(turns.overdue(at(3999)));
        assertFalse(turns.overdue(at(4000)));
    }

    @Test
    void aTurnLastsFromItsLastPiece() {
        assertTrue(turns.now().client());
        assertEquals(500 * MILLI, turns.now().lasted(at(500)));
        UploadTurns.Turn first = turns.now();
        turns.clients(at(100));
        assertSame(first, turns.now());
        turns.servers(at(600));
        assertFalse(turns.now().client());
        turns.servers(at(900));
        assertEquals(100 * MILLI, turns.now().lasted(at(1000)));
    }

    /** The time runs from the head, though the relay began later. */
    @Test
    void theHeadCameFirst() {
        UploadTurns late = new UploadTurns(START, at(1000));
        assertFalse(late.overdue(at(2999)));
        assertTrue(late.overdue(at(3000)));
        assertEquals(500 * MILLI, late.now().lasted(at(1500)));
    }

    /** An idle connection is the client's while it is to go on, and as its piece may have crossed the end; not once the server has all. */
    @Test
    void whoLetAConnectionIdle() {
        assertTrue(turns.paused(at(0)));
        assertTrue(turns.paused(at(60_000)));
        turns.servers(at(500));
        assertTrue(turns.paused(at(1499)));
        assertFalse(turns.paused(at(1500)));
        turns.whole(at(1600));
        assertFalse(turns.paused(at(1600)));
    }
}

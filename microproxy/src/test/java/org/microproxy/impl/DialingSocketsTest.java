package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.Socket;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.Test;

class DialingSocketsTest {

    /** An address that is tried on another thread may bring its socket when the dial is over. */
    @Test
    void aSocketThatComesLateIsClosedAndNotKept() throws Exception {
        Set<Socket> all = ConcurrentHashMap.newKeySet();
        DialingSockets dial = new DialingSockets(all);
        try (Socket winner = new Socket(); Socket late = new Socket(); Socket others = new Socket()) {
            all.add(others);
            dial.add(winner);
            assertEquals(Set.of(winner, others), all);
            dial.over();
            dial.add(late);
            assertTrue(late.isClosed());
            assertFalse(winner.isClosed());
            assertEquals(Set.of(others), all);
        }
    }
}

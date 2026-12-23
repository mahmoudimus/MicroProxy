package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

/** Names with a final dot in {@link HostRules}: the target's and the SNI's are matched without it. */
class HostRulesTest {

    @Test
    void oneFinalDotIsNoPartOfAName() {
        HostRules ignore = HostRules.of(List.of("^name\\.example:443$"), List.of());
        for (String name : List.of("name.example:443", "name.example.:443", "NAME.EXAMPLE.:443")) {
            assertTrue(ignore.ignoredByTarget(name), name);
            assertTrue(ignore.ignored(name, null), name);
            assertTrue(ignore.ignored("192.0.2.1:443", name), name);
        }
        for (String other : List.of("name.example..:443", "name.example.:444", "name.example.org.:443")) {
            assertFalse(ignore.ignoredByTarget(other), other);
            assertFalse(ignore.ignored("192.0.2.1:443", other), other);
        }
        HostRules allow = HostRules.of(List.of(), List.of("^name\\.example:"));
        assertFalse(allow.ignored("name.example.:443", null));
        assertTrue(allow.ignored("other.example.:443", null));
    }

    @Test
    void addressesAndADotAloneAreAsTheyWere() {
        HostRules ignore = HostRules.of(List.of("^\\[::1\\]:443$", "^\\.:443$"), List.of());
        assertEquals(List.of(true, true, false), List.of(ignore.ignoredByTarget("[::1]:443"), ignore.ignoredByTarget(".:443"),
                ignore.ignoredByTarget("[::2]:443")));
    }
}

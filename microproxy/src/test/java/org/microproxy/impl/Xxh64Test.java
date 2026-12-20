package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class Xxh64Test {

    private static long of(String s, long seed) {
        return Xxh64.hash(s.getBytes(StandardCharsets.UTF_8), seed);
    }

    @Test
    void itHasTheReferenceValues() {
        assertEquals(0xEF46DB3751D8E999L, of("", 0));
        assertEquals(0xD24EC4F1A98C6E5BL, of("a", 0));
        assertEquals(0x44BC2CF5AD770999L, of("abc", 0));
        // 39 bytes: a stripe of 32, then 8 and the rest.
        assertEquals(0xFBCEA83C8A378BF1L, of("Nobody inspects the spammish repetition", 0));
    }

    @Test
    void theSeedAndTheRangeCount() {
        assertNotEquals(of("abc", 0), of("abc", 1));
        byte[] padded = "xxabcyy".getBytes(StandardCharsets.UTF_8);
        assertEquals(of("abc", 7), Xxh64.hash(padded, 2, 3, 7));
    }
}

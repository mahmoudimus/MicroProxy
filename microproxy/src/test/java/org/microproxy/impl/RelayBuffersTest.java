package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import org.junit.jupiter.api.Test;

/** Which buffer a body's relay gets, and what for. */
class RelayBuffersTest {

    private final RelayBuffers buffers = new RelayBuffers();
    private final DownstreamConnectionLimits limits =
            new DownstreamConnectionLimits(DownstreamConnectionLimits.Limits.of(-1, -1, 64L << 20, -1, 16_384));

    private DownstreamConnectionLimits.Permit place() throws Exception {
        DownstreamConnectionLimits.Permit place = limits.admit(InetAddress.getByName("203.0.113.1"));
        place.login("alice");
        return place;
    }

    /** A relay begins with a small one, that costs its client nothing more; a large one is charged while it is held. */
    @Test
    void aLargeOneIsForBodiesThatHaveUseOfIt() throws Exception {
        DownstreamConnectionLimits.Permit place = place();
        long before = limits.bytes();
        byte[] first = buffers.take(false, place);
        assertEquals(RelayBuffers.SMALL, first.length);
        assertEquals(before, limits.bytes());
        // (Filled: there may be more. Not filled: that was all there is for now.)
        assertTrue(RelayBuffers.more(first.length));
        assertFalse(RelayBuffers.more(first.length - 1));
        buffers.give(first, place);
        byte[] next = buffers.take(true, place);
        assertEquals(RelayBuffers.LARGE, next.length);
        assertEquals(before + RelayBuffers.LARGE, limits.bytes());
        buffers.give(next, place);
        assertEquals(before, limits.bytes());
        assertEquals(0, buffers.outstanding());
    }

    /** Without room for a large one it goes on with a small one. */
    @Test
    void withoutRoomItIsASmallOne() throws Exception {
        DownstreamConnectionLimits.Permit place = place();
        while (place.takeSpare(RelayBuffers.LARGE)) { }
        long full = limits.bytes();
        byte[] b = buffers.take(true, place);
        assertEquals(RelayBuffers.SMALL, b.length);
        buffers.give(b, place);
        assertEquals(full, limits.bytes());
    }

    /** A connection that no limit counts gets a large one for nothing. */
    @Test
    void withoutAPlaceNothingIsCharged() {
        byte[] b = buffers.take(true, null);
        assertEquals(RelayBuffers.LARGE, b.length);
        buffers.give(b, null);
        assertEquals(0, buffers.bytes());
        assertEquals(0, limits.bytes());
    }
}

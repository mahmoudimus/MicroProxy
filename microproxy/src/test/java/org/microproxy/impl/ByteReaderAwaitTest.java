package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import org.junit.jupiter.api.Test;

class ByteReaderAwaitTest {

    /** Who asks whether there is data finds it buffered, or else the stream has ended ({@link ServerConnection#checkStillOpen}). */
    @Test
    void whatIsThereIsBuffered() throws Exception {
        ByteReader in = new ByteReader(new ByteArrayInputStream(new byte[] {1, 2, 3}), new BufferPool(16, 1));
        assertTrue(in.awaitData());
        assertEquals(3, in.buffered());
        ByteReader ended = new ByteReader(new ByteArrayInputStream(new byte[0]), new BufferPool(16, 1));
        assertTrue(ended.awaitData());
        assertEquals(0, ended.buffered());
    }

    /** One whose first byte had to be waited for has the rest of what came with it buffered too, as a TLS record's. */
    @Test
    void whatCameWithTheFirstByteIsBuffered() throws Exception {
        ByteReader in = new ByteReader(new java.io.InputStream() {
            private int at;

            @Override
            public int read() {
                return at++ < 5 ? at : -1;
            }

            @Override
            public int available() {
                return at == 0 || at >= 5 ? 0 : 5 - at;
            }
        }, new BufferPool(16, 1));
        assertTrue(in.awaitData());
        assertEquals(5, in.buffered());
        org.junit.jupiter.api.Assertions.assertArrayEquals(new byte[] {1, 2, 3, 4, 5}, in.peekBuffered());
    }

    /** With what was buffered handed on, which may take long to write, no buffer is held for it. */
    @Test
    void whatIsReadLeavesNoBuffer() throws Exception {
        BufferPool pool = new BufferPool(16, 1);
        ByteReader in = new ByteReader(new java.io.ByteArrayInputStream(new byte[] {1, 2, 3}), pool);
        assertTrue(in.awaitData());
        assertEquals(1, pool.outstanding());
        byte[] b = new byte[8];
        assertEquals(3, in.readBody(b, 0, 8));
        assertEquals(0, pool.outstanding());
    }
}

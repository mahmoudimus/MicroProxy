package io.github.mahmoudimus.zstd.encoder;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

class OutputTest {

    private static final int MOST = Integer.MAX_VALUE - 8;

    @Test
    void itGrowsByHalf() {
        assertEquals(150, Output.grown(100, 1));
        assertEquals(150, Output.grown(100, 50));
        assertEquals(151, Output.grown(100, 51));
        assertEquals(3, Output.grown(0, 3));
        assertEquals(1_500_000_000, Output.grown(1_000_000_000, 3));
    }

    /** Half as much again is over an int from 1,431,655,766 bytes on, and over an array a little before. */
    @Test
    void itGrowsToTheLargestArrayAtOnce() {
        for (int size : new int[] {1_431_655_760, 1_431_655_765, 1_431_655_766, 2_000_000_000, MOST - 3}) {
            assertEquals(MOST, Output.grown(size, 3), size + " bytes");
        }
        assertEquals(MOST - 1, Output.grown(1_431_655_759, 3));
    }

    @Test
    void moreThanAnArrayHoldsDoesNotFit() {
        assertThrows(OutOfMemoryError.class, () -> Output.grown(MOST, 1));
        assertThrows(OutOfMemoryError.class, () -> Output.grown(2_000_000_000, 2_000_000_000));
    }

    @Test
    void whatWasWrittenStays() {
        Output out = new Output(1);
        for (int i = 0; i < 1000; i++) out.write(new byte[] {(byte) i, (byte) (i >> 8), 7}, 2);
        assertEquals(2000, out.size);
        byte[] expected = new byte[2000];
        for (int i = 0; i < 1000; i++) {
            expected[2 * i] = (byte) i;
            expected[2 * i + 1] = (byte) (i >> 8);
        }
        assertArrayEquals(expected, Arrays.copyOf(out.bytes, out.size));
    }
}

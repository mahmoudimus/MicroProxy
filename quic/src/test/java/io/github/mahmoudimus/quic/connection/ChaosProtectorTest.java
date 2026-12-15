package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.mahmoudimus.quic.frame.Frame;
import io.github.mahmoudimus.quic.frame.FrameDecoder;
import io.github.mahmoudimus.quic.packet.PacketType;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.random.RandomGenerator;
import org.junit.jupiter.api.Test;

/** {@link ChaosProtector} with scripted randomness, so each layout it can produce is checked exactly. */
class ChaosProtectorTest {

    private static final int HELLO = 770;
    private static final int PADDING = 400;

    /** Returns the scripted values for bounded draws, in order, then 0; anything else is not expected. */
    private static RandomGenerator scripted(int... values) {
        Deque<Integer> queue = new ArrayDeque<>();
        for (int v : values) queue.add(v);
        return new RandomGenerator() {
            @Override
            public int nextInt(int bound) {
                int v = queue.isEmpty() ? 0 : queue.poll();
                if (v < 0 || v >= bound) throw new IllegalStateException(v + " outside [0, " + bound + ")");
                return v;
            }

            @Override
            public long nextLong() {
                throw new UnsupportedOperationException("only bounded draws are scripted");
            }
        };
    }

    /** The second Initial of a large hello: the rest of the CRYPTO data, then padding. */
    private static ByteBuffer payload(byte[] hello) {
        ByteBuffer out = ByteBuffer.allocate(1 + 2 + 2 + HELLO + PADDING);
        new Frame.Crypto(0, ByteBuffer.wrap(hello)).encode(out);
        while (out.hasRemaining()) out.put((byte) 0);
        return out.flip();
    }

    private static byte[] hello() {
        byte[] b = new byte[HELLO];
        for (int i = 0; i < b.length; i++) b[i] = (byte) (i * 31 + 7);
        return b;
    }

    private record Layout(int crypto, int pings, byte[] data) {}

    private static Layout layout(ByteBuffer payload) throws Exception {
        List<Frame> frames = FrameDecoder.decodeAll(payload.duplicate(), PacketType.INITIAL);
        byte[] data = new byte[HELLO];
        int crypto = 0;
        int pings = 0;
        int covered = 0;
        for (Frame f : frames) {
            if (f instanceof Frame.Crypto c) {
                crypto++;
                int n = c.data().remaining();
                c.data().duplicate().get(data, (int) c.offset(), n);
                covered += n;
            } else if (f instanceof Frame.Ping) {
                pings++;
            }
        }
        assertEquals(HELLO, covered, "CRYPTO data covered exactly once");
        return new Layout(crypto, pings, data);
    }

    @Test
    void aSplitThatLandsOnAOneBytePieceIsSkippedAsQuicheSkipsIt() throws Exception {
        byte[] hello = hello();
        ByteBuffer payload = payload(hello);
        int size = payload.remaining();
        // 2 splits; the first keeps 1 byte; the second picks that 1-byte frame and is skipped; 2 PINGs
        ChaosProtector.protect(payload, scripted(0, 0, 0, 0, 0));
        assertEquals(size, payload.remaining());
        Layout l = layout(payload);
        assertEquals(2, l.crypto());
        assertEquals(2, l.pings());
        assertArrayEquals(hello, l.data());
    }

    @Test
    void theFirstSplitAlwaysHappensSoTheHelloTakesAtLeastTwoFrames() throws Exception {
        // the fewest splits (2) and PINGs (2), with every later split skipped where it can be
        for (int keep = 0; keep < HELLO - 1; keep++) {
            byte[] hello = hello();
            ByteBuffer payload = payload(hello);
            int second = keep == 0 ? 0 : keep == HELLO - 2 ? 1 : 0;
            ChaosProtector.protect(payload, scripted(0, 0, keep, second, 0));
            Layout l = layout(payload);
            assertEquals(keep == 0 || keep == HELLO - 2 ? 2 : 3, l.crypto(), "keep " + (keep + 1));
            assertEquals(2, l.pings());
            assertArrayEquals(hello, l.data());
        }
    }

    @Test
    void theMostSplitsAndPingsKeepThePacketSizeAndItsData() throws Exception {
        byte[] hello = hello();
        ByteBuffer payload = payload(hello);
        int size = payload.remaining();
        // 10 splits, each cutting 1 byte off the newest frame; 10 PINGs
        int[] script = new int[2 + 10 * 2];
        int i = 0;
        script[i++] = 8;
        for (int s = 0; s < 10; s++) {
            script[i++] = s;      // the newest frame
            script[i++] = 0;      // keep 1 byte
        }
        script[i] = 8;
        ChaosProtector.protect(payload, scripted(script));
        assertEquals(size, payload.remaining());
        Layout l = layout(payload);
        assertEquals(11, l.crypto());
        assertEquals(10, l.pings());
        assertArrayEquals(hello, l.data());
    }
}

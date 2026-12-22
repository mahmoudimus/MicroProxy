package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.TestSupport;

@Timeout(value = 60, unit = TimeUnit.SECONDS)
class BytePipeTest {

    private final BytePipe pipe = new BytePipe();

    /** Starts a write that fills the pipe and waits. */
    private CompletableFuture<Object> blockedWrite() {
        CompletableFuture<Object> written = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                written.complete(pipe.write(new byte[BytePipe.SIZE + 1], 0, BytePipe.SIZE + 1));
            } catch (Throwable t) {
                written.complete(t);
            }
        });
        TestSupport.eventually("the pipe is full", () -> pipe.available() == BytePipe.SIZE);
        assertFalse(written.isDone());
        return written;
    }

    /** A write has its limit in all, though the reader takes a byte now and then. */
    @Test
    void aReaderThatTakesLittleDoesNotStretchTheLimit() throws Exception {
        CompletableFuture<Object> written = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try (BoundedOutput.Limit limit = BoundedOutput.limit(1_000)) {
                // (The first piece fills the pipe.)
                written.complete(pipe.write(new byte[BytePipe.SIZE + 1_000], 0, BytePipe.SIZE + 1_000));
            } catch (Throwable t) {
                written.complete(t);
            }
        });
        while (!written.isDone()) {
            pipe.read(new byte[1], 0, 1, 1_000);
            java.util.concurrent.locks.LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(100));
        }
        assertInstanceOf(BoundedOutput.Stalled.class, written.get());
    }

    /** An exchange closed from another thread: its writer neither waits on nor starts. */
    @Test
    void aFailedPipeTakesNoMore() throws Exception {
        CompletableFuture<Object> written = blockedWrite();
        pipe.fail(new IOException("over"));
        assertInstanceOf(IOException.class, written.get(20, TimeUnit.SECONDS));
        assertThrows(IOException.class, () -> pipe.write(new byte[1], 0, 1));
        byte[] read = new byte[BytePipe.SIZE];
        assertEquals(BytePipe.SIZE, pipe.read(read, 0, read.length, 1), "what was written can be read");
        assertThrows(IOException.class, () -> pipe.read(read, 0, 1, 1));
    }

    @Test
    void aReaderThatIsDoneFreesTheWriter() throws Exception {
        CompletableFuture<Object> written = blockedWrite();
        pipe.close(true);
        assertEquals(false, written.get(20, TimeUnit.SECONDS), "dropped");
        assertFalse(pipe.write(new byte[1], 0, 1));
        BytePipe closed = new BytePipe();
        closed.close(false);
        assertThrows(IOException.class, () -> closed.write(new byte[1], 0, 1));
    }

    @Test
    void bytesKeepTheirOrderAroundTheBuffersEnd() throws Exception {
        byte[] sent = new byte[3 * BytePipe.SIZE + 7];
        for (int i = 0; i < sent.length; i++) sent[i] = (byte) (i * 31 >>> 3);
        Thread.ofVirtual().start(() -> {
            try {
                for (int i = 0; i < sent.length; i += 1000) pipe.write(sent, i, Math.min(1000, sent.length - i));
                pipe.end();
            } catch (IOException e) {
                pipe.fail(e);
            }
        });
        byte[] got = new byte[sent.length + 1];
        int n = 0;
        for (int r; (r = pipe.read(got, n, Math.min(got.length - n, 777), 0)) >= 0; ) n += r;
        assertArrayEquals(sent, Arrays.copyOf(got, n));
        assertTrue(pipe.over());
    }
}

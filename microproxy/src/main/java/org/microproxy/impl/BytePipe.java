package org.microproxy.impl;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Bytes from one thread to another, through one buffer: the writer waits while it is full, so the
 * slower of the two sets the pace. The buffer is there from the first byte written until the pipe is
 * done.
 */
final class BytePipe {

    static final int SIZE = 64 * 1024;

    private final ReentrantLock lock = new ReentrantLock();
    private final Condition changed = lock.newCondition();
    // Guarded by lock.
    private byte[] buffer;
    private int start;
    private int count;
    /** The writer has written all. */
    private boolean ended;
    /** What reads fail with, or null. */
    private IOException failure;
    /** The reader takes no more: writes fail. */
    private boolean closed;
    /** The reader has all it needs: what is written is dropped. */
    private boolean enough;

    /**
     * Writes {@code len} bytes, waiting while the buffer is full. If the calling thread has a {@link
     * BoundedOutput#limit}, each {@link BoundedOutput#PIECE} of them has that long, however little of it the
     * reader takes at a time.
     *
     * @return false if the reader has all it needs: they were dropped
     * @throws SocketException if the reader has closed the pipe, or it has failed, now or during the wait
     */
    boolean write(byte[] from, int off, int len) throws IOException {
        int millis = BoundedOutput.limitMillisOrNone();
        for (int n; len > 0; off += n, len -= n) {
            n = millis == 0 ? len : Math.min(len, BoundedOutput.PIECE);
            if (!write(from, off, n, millis)) return false;
        }
        lock.lock();
        try {
            return !enough;
        } finally {
            lock.unlock();
        }
    }

    /** @param millis how long it may take, 0 for ever */
    private boolean write(byte[] from, int off, int len, int millis) throws IOException {
        lock.lock();
        try {
            long nanos = TimeUnit.MILLISECONDS.toNanos(millis);
            while (len > 0) {
                while (count == SIZE && !closed && !enough && failure == null) {
                    if (millis == 0) {
                        changed.await();
                    } else {
                        if (nanos <= 0) throw new BoundedOutput.Stalled(millis, null);
                        nanos = changed.awaitNanos(nanos);
                    }
                }
                if (closed) throw new SocketException("the other side of the exchange is over");
                if (enough) return false;
                if (failure != null) throw new SocketException(failure.getMessage());
                if (buffer == null) buffer = new byte[SIZE];
                int at = (start + count) % SIZE;
                int n = Math.min(len, Math.min(SIZE - count, SIZE - at));
                System.arraycopy(from, off, buffer, at, n);
                count += n;
                off += n;
                len -= n;
                changed.signalAll();
            }
            return !enough;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted while writing");
        } finally {
            lock.unlock();
        }
    }

    /**
     * Reads what there is, waiting for the first byte.
     *
     * @param millis how long to wait, 0 for ever
     * @return the bytes read, -1 at the end
     */
    int read(byte[] to, int off, int len, int millis) throws IOException {
        if (len == 0) return 0;
        lock.lock();
        try {
            long nanos = TimeUnit.MILLISECONDS.toNanos(millis);
            while (count == 0) {
                if (closed) throw new SocketException("Socket is closed");
                if (failure != null) throw new IOException(failure.getMessage(), failure);
                if (ended) return -1;
                if (millis == 0) {
                    changed.await();
                } else {
                    if (nanos <= 0) throw new SocketTimeoutException("Read timed out");
                    nanos = changed.awaitNanos(nanos);
                }
            }
            int n = Math.min(len, Math.min(count, SIZE - start));
            System.arraycopy(buffer, start, to, off, n);
            start = (start + n) % SIZE;
            count -= n;
            changed.signalAll();
            return n;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted while reading");
        } finally {
            lock.unlock();
        }
    }

    /** How many bytes can be read without waiting. */
    int available() {
        lock.lock();
        try {
            return count;
        } finally {
            lock.unlock();
        }
    }

    /** Whether the writer has written all, and the reader read it. */
    boolean over() {
        lock.lock();
        try {
            return ended && count == 0;
        } finally {
            lock.unlock();
        }
    }

    /** The writer has written all: reads end once they have it. */
    void end() {
        lock.lock();
        try {
            ended = true;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /**
     * No more is written, though not all was, whoever says so: writes fail, and reads fail with
     * {@code cause} once they have the rest.
     */
    void fail(IOException cause) {
        lock.lock();
        try {
            if (!ended && failure == null) failure = cause;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /**
     * The reader is done: its reads fail, and so do writes, or, if {@code hasAll}, what they write
     * is dropped.
     */
    void close(boolean hasAll) {
        lock.lock();
        try {
            if (closed || enough) return;
            closed = !hasAll;
            enough = hasAll;
            if (hasAll) ended = true;
            buffer = null;
            count = 0;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /** The writer's end. Closing it does nothing ({@link #end}). */
    OutputStream output() {
        return new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                write(new byte[] {(byte) b}, 0, 1);
            }

            @Override
            public void write(byte[] b, int off, int len) throws IOException {
                BytePipe.this.write(b, off, len);
            }
        };
    }

    /** The reader's end, whose reads wait for {@code millis} at most. */
    InputStream input(java.util.function.IntSupplier millis) {
        return new InputStream() {
            @Override
            public int read() throws IOException {
                byte[] one = new byte[1];
                return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
            }

            @Override
            public int read(byte[] b, int off, int len) throws IOException {
                return BytePipe.this.read(b, off, len, millis.getAsInt());
            }

            @Override
            public int available() {
                return BytePipe.this.available();
            }
        };
    }
}

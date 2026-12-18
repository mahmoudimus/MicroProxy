package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * A deadline further off than a socket timeout can say (over {@link Integer#MAX_VALUE} ms): a read
 * that the int cap alone ended, short of the deadline and with no timeout of the socket's own, is
 * not a timeout; the read goes on.
 */
class ByteReaderIntCapTest {

    /** As long as a socket timeout can be. */
    private static final long CAP = TimeUnit.MILLISECONDS.toNanos(Integer.MAX_VALUE);

    /** A socket whose timeout is only recorded; reads come from the stream given to the reader. */
    private static final class TimeoutSocket extends Socket {
        volatile int timeout;

        @Override
        public synchronized int getSoTimeout() {
            return timeout;
        }

        @Override
        public synchronized void setSoTimeout(int timeout) {
            this.timeout = timeout;
        }
    }

    /** Times out once (as a read the int cap bounded would, after waiting {@code waited}), then gives {@code x}. */
    private static InputStream timingOutOnce(TimeoutSocket socket, AtomicInteger reads, Runnable waited) {
        return new InputStream() {
            @Override
            public int read() throws IOException {
                if (reads.getAndIncrement() == 0) {
                    if (socket != null) assertEquals(Integer.MAX_VALUE, socket.timeout, "the socket's timeout, capped");
                    waited.run();
                    throw new SocketTimeoutException("Read timed out");
                }
                return 'x';
            }

            @Override
            public int read(byte[] b, int off, int len) throws IOException {
                int c = read();
                b[off] = (byte) c;
                return 1;
            }
        };
    }

    @Test
    void aReadTheIntCapEndedGoesOnTowardAFarDeadline() throws IOException {
        TimeoutSocket socket = new TimeoutSocket();
        AtomicInteger reads = new AtomicInteger();
        java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong();
        ByteReader reader = new ByteReader(timingOutOnce(socket, reads, () -> now.addAndGet(CAP)), 64);
        reader.clock = now::get;
        reader.beginResponseDeadline(socket, System.nanoTime() + TimeUnit.DAYS.toNanos(365));
        assertEquals('x', reader.read());
        assertEquals(2, reads.get());
    }

    @Test
    void aBufferedReadTheIntCapEndedGoesOnTowardAFarDeadline() throws IOException {
        TimeoutSocket socket = new TimeoutSocket();
        AtomicInteger reads = new AtomicInteger();
        java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong();
        ByteReader reader = new ByteReader(timingOutOnce(socket, reads, () -> now.addAndGet(CAP)), 64);
        reader.clock = now::get;
        reader.beginResponseDeadline(socket, System.nanoTime() + TimeUnit.DAYS.toNanos(365));
        assertEquals('x', reader.peek());
        assertEquals(2, reads.get());
    }

    @Test
    void aWaitTheIntCapEndedGoesOnTowardAFarDeadline() throws IOException {
        TimeoutSocket socket = new TimeoutSocket();
        AtomicInteger reads = new AtomicInteger();
        java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong();
        ByteReader reader = new ByteReader(timingOutOnce(socket, reads, () -> now.addAndGet(CAP)), 64);
        reader.clock = now::get;
        reader.beginResponseDeadline(socket, System.nanoTime() + TimeUnit.DAYS.toNanos(365));
        reader.awaitNext();
        assertEquals('x', reader.read());
        assertEquals(2, reads.get());
    }

    /** A read that timed out well before the cap is a timeout (of whatever made it), not the cap's: not read again. */
    @Test
    void aReadThatTimedOutBeforeTheCapIsATimeout() throws IOException {
        TimeoutSocket socket = new TimeoutSocket();
        AtomicInteger reads = new AtomicInteger();
        java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong();
        ByteReader reader = new ByteReader(timingOutOnce(socket, reads, () -> now.addAndGet(1_000_000)), 64);
        reader.clock = now::get;
        reader.beginResponseDeadline(socket, System.nanoTime() + TimeUnit.DAYS.toNanos(365));
        org.junit.jupiter.api.Assertions.assertThrows(SocketTimeoutException.class, reader::read);
        assertEquals(1, reads.get());
    }

    /** A stream's socket times out for reasons of its own (its request_timeout, say): not read again. */
    @Test
    void aStreamSocketsTimeoutIsATimeout() throws IOException {
        AtomicInteger reads = new AtomicInteger();
        java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong();
        InputStream in = timingOutOnce(null, reads, () -> now.addAndGet(CAP));
        StreamSocket socket = new StreamSocket(new StreamSocket.Stream() {
            @Override
            public void setReadTimeout(int millis) {}

            @Override
            public int readTimeout() {
                return 0;
            }

            @Override
            public void endTunnelOutput() {}

            @Override
            public void closeTunnel() {}

            @Override
            public void cutTunnel() {}

            @Override
            public String logPrefix() {
                return "";
            }
        }, in, java.io.OutputStream.nullOutputStream(), new java.net.InetSocketAddress(0),
                new java.net.InetSocketAddress(0));
        ByteReader reader = new ByteReader(in, 64);
        reader.clock = now::get;
        reader.beginResponseDeadline(socket, System.nanoTime() + TimeUnit.DAYS.toNanos(365));
        org.junit.jupiter.api.Assertions.assertThrows(SocketTimeoutException.class, reader::read);
        assertEquals(1, reads.get());
    }
}

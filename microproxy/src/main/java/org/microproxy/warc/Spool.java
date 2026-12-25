package org.microproxy.warc;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.lang.ref.Cleaner;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;

/**
 * Collects a body as it streams past: in memory up to a threshold, then in a temporary file that
 * is deleted when the spool is closed (or garbage collected, should nobody close it). Tracks the SHA-1 of what it holds
 * and stops (marking itself truncated) at a size limit.
 */
final class Spool implements AutoCloseable {

    private static final Cleaner CLEANER = Cleaner.create();
    static final int MEMORY_LIMIT = 1 << 20;
    /** Told of each spool that opens a file, for tests: one that keeps them keeps the collector from closing them. */
    static volatile java.util.function.Consumer<Spool> opened;

    private final Path tempDir;
    private final long maxSize;
    private final MessageDigest sha1 = Warc.sha1();
    private ByteArrayOutputStream memory = new ByteArrayOutputStream();
    private FileChannel file;
    private volatile boolean closed;
    private Cleaner.Cleanable cleanable;
    private long size;
    private boolean truncated;

    Spool(Path tempDir, long maxSize) {
        this.tempDir = tempDir;
        this.maxSize = maxSize;
    }

    /** Takes {@code data}; once {@link #close}d, nothing any more. */
    void add(byte[] data) {
        if (closed || truncated || data.length == 0) return;
        int n = (int) Math.min(data.length, maxSize - size);
        if (n < data.length) truncated = true;
        if (n <= 0) return;
        sha1.update(data, 0, n);
        size += n;
        try {
            if (file == null && memory.size() + n > MEMORY_LIMIT) {
                FileChannel channel = temporary();
                cleanable = CLEANER.register(this, () -> closeQuietly(channel));
                file = channel;
                java.util.function.Consumer<Spool> hook = opened;
                if (hook != null) hook.accept(this);
                writeFully(ByteBuffer.wrap(memory.toByteArray()));
                memory = null;
            }
            if (file != null) {
                writeFully(ByteBuffer.wrap(data, 0, n));
            } else {
                memory.write(data, 0, n);
            }
        } catch (IOException | RuntimeException e) {
            // (Closed meanwhile, by whoever ends the exchange.)
            if (closed) return;
            // (A file system may refuse in its own way: UnsupportedOperationException, say.)
            throw new UncheckedIOException("cannot spool body for WARC record", e instanceof IOException io ? io : new IOException(e));
        }
    }

    private FileChannel temporary() throws IOException {
        Path path = Files.createTempFile(tempDir, "spool-", ".tmp");
        try {
            return FileChannel.open(path, StandardOpenOption.READ, StandardOpenOption.WRITE, StandardOpenOption.DELETE_ON_CLOSE);
        } catch (IOException | RuntimeException e) {
            // (Too many open files, say: nothing else would delete it.)
            try {
                Files.deleteIfExists(path);
            } catch (IOException | RuntimeException left) {
                e.addSuppressed(left);
            }
            throw e;
        }
    }

    private void writeFully(ByteBuffer b) throws IOException {
        while (b.hasRemaining()) file.write(b);
    }

    /** Whether its file is open (for tests). */
    boolean isOpen() {
        return file != null && file.isOpen();
    }

    long size() {
        return size;
    }

    boolean truncated() {
        return truncated;
    }

    /** {@code sha1:} and the base32 digest of the content. */
    String digest() {
        try {
            return Warc.digestString(((MessageDigest) sha1.clone()).digest());
        } catch (CloneNotSupportedException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The content, from the start. */
    InputStream open() throws IOException {
        if (file == null) return new ByteArrayInputStream(memory.toByteArray());
        file.position(0);
        return new FilterInputStream(Channels.newInputStream(file)) {
            @Override
            public void close() {
                // Leave the channel open; the spool owns it.
            }
        };
    }

    @Override
    public void close() {
        closed = true;
        if (cleanable != null) cleanable.clean();
        memory = null;
    }

    private static void closeQuietly(FileChannel channel) {
        try {
            channel.close();
        } catch (IOException ignored) {
            // The file is deleted on close; nothing else to do.
        }
    }
}

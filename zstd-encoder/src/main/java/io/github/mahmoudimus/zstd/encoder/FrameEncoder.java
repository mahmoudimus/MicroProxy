package io.github.mahmoudimus.zstd.encoder;

/** Writes one frame (RFC 8878 section 3.1.1), block by block. */
final class FrameEncoder {

    private static final int MAGIC = 0xFD2FB528;

    final Output out;
    private final Matcher matcher;
    private final BlockEncoder blocks;
    private final int maxBlock;

    /** Writes the frame's header, with {@code size}, the length of its data, unless that is -1. */
    FrameEncoder(int windowBits, long size, Output out) {
        this.out = out;
        int window = 1 << windowBits;
        out.writeLittleEndian(MAGIC, 4);
        if (size < 0) {
            out.writeLittleEndian(0, 1);
            windowDescriptor(windowBits);
        } else {
            // Data that fits the window is a window of its own ("single segment").
            boolean single = size <= window;
            int format = size < 256 ? 0 : size < 256 + (1 << 16) ? 1 : size < 1L << 32 ? 2 : 3;
            out.writeLittleEndian(format << 6 | (single ? 1 << 5 : 0), 1);
            if (!single) windowDescriptor(windowBits);
            out.writeLittleEndian(format == 1 ? size - 256 : size, 1 << format);
        }
        maxBlock = Math.min(window, BlockEncoder.MAX_BLOCK);
        matcher = new Matcher(window, maxBlock, size);
        blocks = new BlockEncoder(matcher);
    }

    private void windowDescriptor(int windowBits) {
        out.writeLittleEndian(windowBits - 10 << 3, 1);
    }

    void write(byte[] data, int offset, int length) {
        while (length > 0) {
            // (A full block waits for more data: if there is none, it is the last.)
            if (matcher.pending() == maxBlock) blocks.write(out, false);
            int n = Math.min(length, maxBlock - matcher.pending());
            matcher.add(data, offset, n);
            offset += n;
            length -= n;
        }
    }

    /** Ends the block, so that all data written so far can be decoded. */
    void flush() {
        if (matcher.pending() > 0) blocks.write(out, false);
    }

    void end() {
        blocks.write(out, true);
    }
}

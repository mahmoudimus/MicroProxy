package org.microproxy;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.microproxy.http.HttpBodies;

/**
 * Decompresses request bodies, as the request direction of Envoy's decompressor filter does: filters,
 * mirrors and the server get a client's compressed upload as plain bytes ({@link
 * HttpProxyServerBootstrap#withRequestDecompression}).
 *
 * <pre>{@code
 * MicroProxy.bootstrap()
 *         .withRequestDecompression(RequestDecompression.builder()
 *                 .maxDecompressedBytes(16 << 20)     // default 64 MiB; a larger body gets 413
 *                 .maxRatio(50)                       // default 100 times the compressed size; beyond it 413
 *                 .build())
 *         .start();
 * }</pre>
 *
 * <p>The body is decompressed as it is read, piece by piece. Its head is rewritten before authorization
 * and the other filters see it: {@code Content-Encoding} is removed, as are the fields that described
 * the compressed bytes ({@code Content-Length}, {@code Content-MD5}, {@code Digest}, {@code
 * Content-Digest}, {@code Repr-Digest}); towards an HTTP/1.1 server the body is chunked.
 *
 * <p>A body with several codings has all of them removed. A request keeps its body and head as they
 * are when one of its codings is not among {@linkplain #codings() those to decompress}, when there are
 * more than {@value #MAX_CODINGS}, when it has a {@code Content-Range} (the body is then part of the compressed bytes), and,
 * unless {@linkplain #ignoreNoTransform() told otherwise}, when its {@code Cache-Control} says {@code
 * no-transform}. So a filter that must see every body has to look at {@code Content-Encoding} itself.
 *
 * <p>A body that is not what its coding says gets {@code 400}, and one past a limit {@code 413}; the server's
 * connection is then closed (its stream reset) before the body's end, so that it never takes what it
 * got for the whole. Both limits hold for what each coding yields.
 */
public final class RequestDecompression {

    /** The most codings a body may have to be decompressed. */
    public static final int MAX_CODINGS = 3;

    /** The default {@link #maxDecompressedBytes()}: 64 MiB. */
    public static final long DEFAULT_MAX_DECOMPRESSED_BYTES = HttpBodies.DEFAULT_MAX_DECODED_BYTES;

    /** The default {@link #maxRatio()}. */
    public static final int DEFAULT_MAX_RATIO = 100;

    /** How much may come out of a body before {@link #maxRatio()} applies: 64 KiB. */
    public static final int RATIO_FREE_BYTES = 64 << 10;

    private final long maxDecompressedBytes;
    private final int maxRatio;
    private final Set<String> codings;
    private final boolean ignoreNoTransform;

    private RequestDecompression(Builder b) {
        maxDecompressedBytes = b.maxDecompressedBytes;
        maxRatio = b.maxRatio;
        codings = java.util.Collections.unmodifiableSet(new LinkedHashSet<>(b.codings));
        ignoreNoTransform = b.ignoreNoTransform;
    }

    /**
     * Starts a builder with the defaults.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Decompression with the defaults.
     *
     * @return the settings
     */
    public static RequestDecompression create() {
        return builder().build();
    }

    /** {@return the most bytes a body may be when decompressed} */
    public long maxDecompressedBytes() {
        return maxDecompressedBytes;
    }

    /** {@return how many times its compressed size a body may be when decompressed; 0 for any} */
    public int maxRatio() {
        return maxRatio;
    }

    /** {@return the content codings that are removed, in lower case} */
    public Set<String> codings() {
        return codings;
    }

    /** {@return whether a body is decompressed even if its request says {@code no-transform}} */
    public boolean ignoreNoTransform() {
        return ignoreNoTransform;
    }

    /**
     * Starts a builder with these settings.
     *
     * @return a new builder
     */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.maxDecompressedBytes = maxDecompressedBytes;
        b.maxRatio = maxRatio;
        b.codings = List.copyOf(codings);
        b.ignoreNoTransform = ignoreNoTransform;
        return b;
    }

    @Override
    public String toString() {
        return "RequestDecompression[maxDecompressedBytes=" + maxDecompressedBytes + ", maxRatio=" + maxRatio
                + ", codings=" + codings + ", ignoreNoTransform=" + ignoreNoTransform + "]";
    }

    /** Builds a {@link RequestDecompression}. */
    public static final class Builder {

        private long maxDecompressedBytes = DEFAULT_MAX_DECOMPRESSED_BYTES;
        private int maxRatio = DEFAULT_MAX_RATIO;
        private List<String> codings = HttpBodies.DECODABLE.stream().sorted().toList();
        private boolean ignoreNoTransform;

        private Builder() {}

        /**
         * The most bytes a body may be when decompressed; a larger one gets {@code 413}.
         *
         * @param bytes the limit, at least 1
         * @return this builder
         */
        public Builder maxDecompressedBytes(long bytes) {
            if (bytes < 1) throw new IllegalArgumentException("the most decompressed bytes must be at least 1: " + bytes);
            maxDecompressedBytes = bytes;
            return this;
        }

        /**
         * How many times its compressed size (as far as it has been read) a body may be when decompressed;
         * a body beyond that gets {@code 413}. The first {@link #RATIO_FREE_BYTES} bytes are free, since a
         * small body of repeated text compresses far better than a large one.
         *
         * @param ratio the limit, or 0 for none but {@link #maxDecompressedBytes}
         * @return this builder
         */
        public Builder maxRatio(int ratio) {
            if (ratio < 0) throw new IllegalArgumentException("the ratio must not be negative: " + ratio);
            maxRatio = ratio;
            return this;
        }

        /**
         * The content codings to remove; by default all that {@link HttpBodies#DECODABLE can be decoded}
         * ({@code gzip}, {@code x-gzip}, {@code deflate}, {@code br}, and {@code zstd} with the {@code
         * zstd-decoder} module).
         *
         * @param names the codings; {@code gzip} stands for {@code x-gzip} too
         * @return this builder
         * @throws IllegalArgumentException if there is none, or one cannot be decoded
         */
        public Builder codings(String... names) {
            List<String> list = new ArrayList<>();
            for (String name : names) {
                String coding = name.strip().toLowerCase(Locale.ROOT);
                if (!HttpBodies.DECODABLE.contains(coding)) {
                    throw new IllegalArgumentException("cannot decompress \"" + coding + "\"; known: "
                            + String.join(", ", HttpBodies.DECODABLE.stream().sorted().toList()));
                }
                list.add(coding);
                if (coding.equals("gzip")) list.add("x-gzip");
            }
            if (list.isEmpty()) throw new IllegalArgumentException("no codings to decompress");
            codings = list;
            return this;
        }

        /**
         * Whether to decompress a body even if its request's {@code Cache-Control} says {@code
         * no-transform} (Envoy's {@code ignore_no_transform_header}); false by default. Turn it on when a
         * filter inspects bodies, which a client could otherwise avoid by sending it.
         *
         * @param ignore whether to ignore it
         * @return this builder
         */
        public Builder ignoreNoTransform(boolean ignore) {
            ignoreNoTransform = ignore;
            return this;
        }

        /**
         * Sets a setting by its name in a properties file without {@code decompress_requests_}: {@code
         * max_bytes}, {@code max_ratio} or {@code ignore_no_transform}.
         *
         * @param name the setting's name
         * @param value its value as text
         * @return this builder
         * @throws IllegalArgumentException if there is no such setting, or the value is not one of its values
         */
        public Builder set(String name, String value) {
            String v = value.strip();
            try {
                return switch (name) {
                    case "max_bytes" -> maxDecompressedBytes(Long.parseLong(v));
                    case "max_ratio" -> maxRatio(Integer.parseInt(v));
                    case "ignore_no_transform" -> {
                        if (!v.equals("true") && !v.equals("false")) throw new IllegalArgumentException("not true or false");
                        yield ignoreNoTransform(v.equals("true"));
                    }
                    default -> throw new IllegalArgumentException("unknown setting");
                };
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("decompress_requests_" + name + "=" + v + ": " + e.getMessage(), e);
            }
        }

        /**
         * Builds the settings.
         *
         * @return the settings
         */
        public RequestDecompression build() {
            return new RequestDecompression(this);
        }
    }
}

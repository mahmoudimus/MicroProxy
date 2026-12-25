package org.microproxy.extras;

import io.github.mahmoudimus.zstd.encoder.ZstdCompressor;
import io.github.mahmoudimus.zstd.encoder.ZstdOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.System.Logger.Level;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.LongAdder;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import org.microproxy.FlowContext;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersBuilder.Body;
import org.microproxy.HttpFiltersSource;
import org.microproxy.SelectiveFilters;
import org.microproxy.http.FullHttpMessage;
import org.microproxy.http.HttpBodies;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.LastHttpContent;
import org.microproxy.impl.StoredResponse;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.StatsSource;
import org.microproxy.thirdparty.jaybrotli.BrotliException;
import org.microproxy.thirdparty.jaybrotli.Encoder;
import org.microproxy.thirdparty.jaybrotli.config.EncoderOptions;

/**
 * Compresses responses the server sent uncompressed, with the best coding the client's {@code
 * Accept-Encoding} allows, as Envoy's compressor filter does. The body is compressed as it passes
 * through, piece by piece, and never buffered whole.
 *
 * <pre>{@code
 * ResponseCompressor compressor = ResponseCompressor.builder()
 *         .minContentLength(256)                      // default 30 bytes, as Envoy
 *         .codings("br", "gzip")                      // default br, gzip, deflate, then zstd
 *         .build();
 * MicroProxy.bootstrap().plusFiltersSource(compressor).start();   // last among the filters
 * }</pre>
 *
 * <p>A response is compressed when all of these hold:
 *
 * <ul>
 *   <li>the request's {@code Accept-Encoding} allows one of the {@linkplain Builder#codings
 *       codings}: the one with the highest quality value wins, ties going to the earlier coding in
 *       the list ({@code br}, {@code gzip}, {@code deflate} and then {@code zstd}, if its module is
 *       there, by default); {@code q=0}
 *       refuses a coding, {@code *} stands for codings not named, {@code x-gzip} for {@code gzip},
 *       and a request without the header gets nothing compressed;
 *   <li>the request is not {@code HEAD} or {@code CONNECT}, and the response is not {@code 206},
 *       has a body ({@code 1xx}, {@code 204} and {@code 304} have none), and has no {@code
 *       Content-Encoding} other than {@code identity};
 *   <li>its {@code Cache-Control} has no {@code no-transform}, and its {@code Transfer-Encoding}
 *       names no coding but {@code chunked};
 *   <li>its {@code Content-Length}, when it has one, is at least {@linkplain
 *       Builder#minContentLength the minimum} (30 bytes by default), and not 0; a response without
 *       one is held until its first body bytes arrive, as Envoy does, and left alone when its body
 *       turns out empty;
 *   <li>its media type is {@linkplain Builder#contentTypes listed} ({@link
 *       #DEFAULT_CONTENT_TYPES} by default). A response without {@code Content-Type} is left
 *       alone, where Envoy would compress it.
 * </ul>
 *
 * <p>A compressed response loses {@code Content-Length} (the proxy then delimits the body by
 * chunked coding for HTTP/1.1 clients, by closing the connection for HTTP/1.0 clients, and by
 * the stream for HTTP/2 and HTTP/3), gets {@code Content-Encoding} and {@code Vary:
 * Accept-Encoding} (added once), has a strong {@code ETag} made weak ({@code W/"..."}), and loses
 * the headers that described the uncompressed bytes: {@code Content-MD5}, {@code Digest}, {@code
 * Content-Digest}, {@code Repr-Digest} and {@code Accept-Ranges}. A response that would have been
 * compressed for a client that allowed a coding gets {@code Vary: Accept-Encoding} too, so caches
 * keep the two apart. A {@code 304} for a client that allows a coding gets the same weak {@code
 * ETag} and loses the same headers, since what it revalidates may be a compressed response (a
 * cache merging the {@code 304} into it would otherwise restore the strong {@code ETag}), unless
 * its own headers rule compression out ({@code no-transform}, {@code Content-Encoding}, a short
 * {@code Content-Length}, or a {@code Content-Type} not listed).
 *
 * <p>{@code gzip} and {@code deflate} (zlib-wrapped) use {@link Deflater} at {@linkplain
 * Builder#compressionLevel zlib's default level}, with a sync flush after each piece of the body;
 * {@code br} uses the bundled jaybrotli encoder at {@linkplain Builder#brotliQuality quality 3}
 * with an {@linkplain Builder#brotliWindowBits 18-bit window} (Envoy's defaults), flushed after
 * each piece too; {@code zstd} uses the {@code zstd-encoder} module, with a {@linkplain
 * Builder#zstdWindowBits window of 18 bits}, and ends a block after each piece. So every piece
 * the server sends goes on to the client at once, decodable up to there. A response that a filter
 * buffered ({@link org.microproxy.http.FullHttpResponse}) is compressed whole.
 *
 * <p>A filter or script may give an exchange a {@link PerRoute} config ({@link
 * FlowContext#setFilterConfig}), as Envoy's per-route compressor config: its minimum length and
 * media types replace the compressor's for that exchange, the settings it leaves out stay the
 * compressor's; {@link PerRoute#DISABLED} leaves the response as it is, without {@code Vary}.
 *
 * <p>Put the compressor last among the filters: filters after it see compressed bodies. Its
 * filters implement {@link SelectiveFilters}, so only the responses it compresses lose the
 * proxy's raw-relay fast path. With metrics on, a proxy registers its stats under {@code
 * compressor} ({@link StatsSource}): for each coding {@code compressor.<coding>.compressed},
 * {@code .not_compressed} (responses not compressed although the client allowed that coding
 * first), {@code .total_uncompressed_bytes} and {@code .total_compressed_bytes}, plus {@code
 * compressor.no_accept_header} and {@code compressor.content_length_too_small}, counted as Envoy
 * counts them (see {@link Snapshot}).
 */
public final class ResponseCompressor implements HttpFiltersSource, StatsSource {

    private static final System.Logger LOG = System.getLogger(ResponseCompressor.class.getName());

    /** Envoy's default {@code min_content_length}: shorter bodies are not compressed. */
    public static final int DEFAULT_MIN_CONTENT_LENGTH = 30;

    /**
     * The media types compressed by default: every {@code text/*} type, Envoy's default list
     * ({@code text/html}, {@code text/plain}, {@code text/css}, {@code text/xml}, {@code
     * application/javascript}, {@code application/json}, {@code application/xhtml+xml}, {@code
     * image/svg+xml}) and the synonyms {@code application/x-javascript}, {@code
     * application/ecmascript}, {@code application/x-json} and {@code application/xml}.
     */
    public static final List<String> DEFAULT_CONTENT_TYPES = List.of("text/*", "application/javascript",
            "application/x-javascript", "application/ecmascript", "application/json", "application/x-json",
            "application/xml", "application/xhtml+xml", "image/svg+xml");

    /**
     * The codings this compressor can produce, in its default order of preference: {@code br}, {@code gzip},
     * {@code deflate} and, when the {@code zstd-encoder} module is on the class path, {@code zstd}. It comes
     * last, so that by default it is used only for clients that prefer it or accept no other.
     */
    public static final List<String> CODINGS = ZstdEncoder.present() ? List.of("br", "gzip", "deflate", "zstd")
            : List.of("br", "gzip", "deflate");

    /** Envoy's default Brotli quality. */
    public static final int DEFAULT_BROTLI_QUALITY = 3;

    /** Envoy's default Brotli window, in bits. */
    public static final int DEFAULT_BROTLI_WINDOW_BITS = 18;

    /** The default zstd window, in bits: as large as Brotli's. */
    public static final int DEFAULT_ZSTD_WINDOW_BITS = 18;

    /**
     * One coding's counts.
     *
     * @param compressed responses compressed with this coding
     * @param notCompressed responses not compressed although the client allowed this coding first
     * @param uncompressedBytes body bytes compressed with this coding, before compression
     * @param compressedBytes the same bodies' bytes after compression
     */
    public record CodingStats(long compressed, long notCompressed, long uncompressedBytes, long compressedBytes) {}

    /**
     * The counts since the compressor was built.
     *
     * @param codings each coding's counts, in order of preference
     * @param noAcceptHeader responses with a body to requests without {@code Accept-Encoding},
     *     unless their {@code Content-Length} is below the minimum, whatever their type (Envoy's
     *     rule)
     * @param contentLengthTooSmall responses whose {@code Content-Length} is below the minimum,
     *     whatever the request's {@code Accept-Encoding} (Envoy's rule)
     */
    public record Snapshot(Map<String, CodingStats> codings, long noAcceptHeader, long contentLengthTooSmall) {}

    private final List<String> codings;
    private final int minContentLength;
    private final List<String> contentTypes;
    private final Set<String> exactTypes;
    private final List<String> typePrefixes;
    private final Settings settings;
    private final int compressionLevel;
    private final int brotliQuality;
    private final int brotliWindowBits;
    private final int zstdWindowBits;
    private final Map<String, Counters> counters = new LinkedHashMap<>();
    private final LongAdder noAcceptHeader = new LongAdder();
    private final LongAdder contentLengthTooSmall = new LongAdder();

    private ResponseCompressor(Builder b) {
        codings = List.copyOf(b.codings);
        minContentLength = b.minContentLength;
        contentTypes = List.copyOf(b.contentTypes);
        Set<String> exact = new LinkedHashSet<>();
        List<String> prefixes = new java.util.ArrayList<>();
        for (String type : b.contentTypes) {
            if (type.endsWith("/*")) {
                prefixes.add(type.substring(0, type.length() - 1));
            } else {
                exact.add(type);
            }
        }
        exactTypes = Set.copyOf(exact);
        typePrefixes = List.copyOf(prefixes);
        settings = new Settings(minContentLength, exactTypes, typePrefixes);
        compressionLevel = b.compressionLevel;
        brotliQuality = b.brotliQuality;
        brotliWindowBits = b.brotliWindowBits;
        zstdWindowBits = b.zstdWindowBits;
        for (String coding : codings) counters.put(coding, new Counters());
    }

    /**
     * Starts a builder with Envoy's defaults.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * A compressor with the defaults: {@link #CODINGS}, bodies of at least 30 bytes, {@link
     * #DEFAULT_CONTENT_TYPES}.
     *
     * @return the compressor
     */
    public static ResponseCompressor create() {
        return builder().build();
    }

    /** {@return the smallest {@code Content-Length} compressed} */
    public int minContentLength() {
        return minContentLength;
    }

    /** {@return the codings produced, in order of preference} */
    public List<String> codings() {
        return codings;
    }

    /** {@return the media types compressed, as {@link Builder#contentTypes} took them} */
    public List<String> contentTypes() {
        return contentTypes;
    }

    /** {@return the zlib level for {@code gzip} and {@code deflate}, -1 for zlib's default} */
    public int compressionLevel() {
        return compressionLevel;
    }

    /** {@return the Brotli quality} */
    public int brotliQuality() {
        return brotliQuality;
    }

    /** {@return the Brotli window, in bits} */
    public int brotliWindowBits() {
        return brotliWindowBits;
    }

    /** {@return the zstd window, in bits} */
    public int zstdWindowBits() {
        return zstdWindowBits;
    }

    /**
     * Starts a builder with this compressor's settings, to make one that differs in some.
     *
     * @return a new builder
     */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.codings = codings;
        b.minContentLength = minContentLength;
        b.contentTypes = contentTypes;
        b.compressionLevel = compressionLevel;
        b.brotliQuality = brotliQuality;
        b.brotliWindowBits = brotliWindowBits;
        b.zstdWindowBits = zstdWindowBits;
        return b;
    }

    /**
     * The counts so far.
     *
     * @return a snapshot of the counters
     */
    public Snapshot snapshot() {
        Map<String, CodingStats> each = new LinkedHashMap<>();
        counters.forEach((coding, c) -> each.put(coding, new CodingStats(c.compressed.sum(), c.notCompressed.sum(),
                c.uncompressedBytes.sum(), c.compressedBytes.sum())));
        return new Snapshot(java.util.Collections.unmodifiableMap(each), noAcceptHeader.sum(),
                contentLengthTooSmall.sum());
    }

    @Override
    public void registerStats(StatsRegistry registry, String prefix) {
        counters.forEach((coding, c) -> {
            String p = prefix + "." + coding;
            registry.counter(p + ".compressed", "Responses compressed with " + coding, c.compressed::sum);
            registry.counter(p + ".not_compressed", "Responses not compressed although the client allowed " + coding,
                    c.notCompressed::sum);
            registry.counter(p + ".total_uncompressed_bytes", "Body bytes compressed with " + coding
                    + ", before compression", c.uncompressedBytes::sum);
            registry.counter(p + ".total_compressed_bytes", "Body bytes compressed with " + coding
                    + ", after compression", c.compressedBytes::sum);
        });
        registry.counter(prefix + ".no_accept_header",
                "Responses long enough to compress, to requests without Accept-Encoding", noAcceptHeader::sum);
        registry.counter(prefix + ".content_length_too_small", "Responses whose Content-Length is below the minimum",
                contentLengthTooSmall::sum);
    }

    /** {@return {@code compressor}, the prefix a proxy registers the compressor's stats under} */
    @Override
    public String statsPrefix() {
        return "compressor";
    }

    @Override
    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
        HttpMethod method = originalRequest.method();
        if (HttpMethod.HEAD.equals(method) || HttpMethod.CONNECT.equals(method)) return null;
        // Read now, before other filters can change what the server is told the client accepts.
        List<String> accepted = originalRequest.headers().getAllElements(HttpHeaderNames.ACCEPT_ENCODING);
        boolean acceptHeader = originalRequest.headers().contains(HttpHeaderNames.ACCEPT_ENCODING);
        return new Exchange(choose(accepted, codings), acceptHeader, flowContext);
    }

    /**
     * The coding to answer with: of {@code codings}, the one {@code acceptEncoding} gives the
     * highest quality value, ties going to the earlier one; null when it allows none.
     *
     * @param acceptEncoding the elements of the request's {@code Accept-Encoding} fields
     * @param codings the codings that may be chosen, in order of preference
     * @return the chosen coding, or null
     */
    static String choose(List<String> acceptEncoding, List<String> codings) {
        Map<String, Integer> named = new HashMap<>();
        Integer wildcard = null;
        for (String element : acceptEncoding) {
            int semi = element.indexOf(';');
            String coding = (semi >= 0 ? element.substring(0, semi) : element).strip().toLowerCase(Locale.ROOT);
            if (coding.isEmpty()) continue;
            int q = semi >= 0 ? quality(element.substring(semi + 1)) : 1000;
            if (q < 0) continue;
            if (coding.equals("*")) {
                wildcard = q;
            } else if (coding.equals("x-gzip")) {
                named.putIfAbsent("gzip", q);
            } else {
                // An explicit gzip outranks x-gzip, which only stands in for it.
                named.put(coding, q);
            }
        }
        String best = null;
        int bestQ = 0;
        for (String coding : codings) {
            Integer q = named.containsKey(coding) ? named.get(coding) : wildcard;
            if (q != null && q > bestQ) {
                best = coding;
                bestQ = q;
            }
        }
        return best;
    }

    /** A {@code ;q=...} parameter list's quality in thousandths, 1000 when absent, -1 when malformed. */
    private static int quality(String params) {
        int q = 1000;
        for (String param : params.split(";")) {
            int eq = param.indexOf('=');
            if (eq < 0) {
                if (param.isBlank()) continue;
                return -1;
            }
            if (!param.substring(0, eq).strip().equalsIgnoreCase("q")) continue;
            String value = param.substring(eq + 1).strip();
            // RFC 9110 qvalue: 0[.ddd] or 1[.000]
            if (!value.matches("0(\\.\\d{0,3})?|1(\\.0{0,3})?")) return -1;
            String digits = value.length() > 2 ? value.substring(2) : "";
            q = (value.charAt(0) - '0') * 1000 + (digits.isEmpty() ? 0 : Integer.parseInt((digits + "00").substring(0, 3)));
        }
        return q;
    }

    /** Whether a response with this status has a body ({@code 1xx}, {@code 204} and {@code 304} have none). */
    private static boolean hasBody(int code) {
        return code >= 200 && code != 204 && code != 304;
    }

    /** Why a response is not compressed, or null when it may be. */
    private static String ineligible(HttpResponse response, long length, Settings settings) {
        int code = response.status().code();
        if (!hasBody(code)) return "no body";
        if (code == 206) return "partial content";
        if (length == 0) return "empty";
        return unsuitable(response, length, false, settings);
    }

    /** The settings an exchange is compressed by: the compressor's, or a {@link PerRoute} config's over them. */
    private record Settings(int minContentLength, Set<String> exactTypes, List<String> typePrefixes) {

        /** {@code types} split into exact types and the prefixes of the {@code type/*} ones. */
        static Settings of(int minContentLength, List<String> types) {
            Set<String> exact = new LinkedHashSet<>();
            List<String> prefixes = new java.util.ArrayList<>();
            for (String type : types) {
                if (type.endsWith("/*")) {
                    prefixes.add(type.substring(0, type.length() - 1));
                } else {
                    exact.add(type);
                }
            }
            return new Settings(minContentLength, Set.copyOf(exact), List.copyOf(prefixes));
        }
    }

    /**
     * Why the representation a response describes is not compressed, judged by its headers alone,
     * or null when it may be; {@code untypedPasses} lets a response without {@code Content-Type}
     * pass, as a {@code 304} usually is.
     */
    private static String unsuitable(HttpResponse response, long length, boolean untypedPasses, Settings settings) {
        HttpHeaders headers = response.headers();
        for (String coding : headers.getAllElements(HttpHeaderNames.CONTENT_ENCODING)) {
            if (!coding.equalsIgnoreCase("identity")) return "already encoded";
        }
        for (String coding : headers.getAllElements(HttpHeaderNames.TRANSFER_ENCODING)) {
            if (!coding.equalsIgnoreCase("chunked")) return "transfer coding";
        }
        for (String directive : headers.getAllElements("Cache-Control")) {
            if (directive.strip().equalsIgnoreCase("no-transform")) return "no-transform";
        }
        if (length >= 0 && length < settings.minContentLength()) return "content length too small";
        if (untypedPasses && !headers.contains(HttpHeaderNames.CONTENT_TYPE)) return null;
        String type = HttpBodies.mediaType(response);
        if (!settings.exactTypes().contains(type) && settings.typePrefixes().stream().noneMatch(type::startsWith)) {
            return "content type";
        }
        return null;
    }

    /** The {@code Content-Length}, or -1 when absent or not a single number. */
    private static long declaredLength(HttpResponse response) {
        List<String> values = response.headers().getAll(HttpHeaderNames.CONTENT_LENGTH);
        if (values.size() != 1) return -1;
        try {
            return Long.parseLong(values.getFirst().strip());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** Adds {@code Accept-Encoding} to {@code Vary} unless it is there already (or {@code Vary: *}). */
    private static void addVary(HttpHeaders headers) {
        for (String element : headers.getAllElements("Vary")) {
            String e = element.strip();
            if (e.equals("*") || e.equalsIgnoreCase("accept-encoding")) return;
        }
        headers.add("Vary", "Accept-Encoding");
    }

    /** Rewrites a head for a body that will be sent with {@code coding}. */
    private static void rewriteHead(HttpResponse response, String coding) {
        HttpHeaders headers = response.headers();
        headers.remove(HttpHeaderNames.CONTENT_LENGTH);
        headers.set(HttpHeaderNames.CONTENT_ENCODING, coding);
        addVary(headers);
        describeCompressed(headers);
    }

    /**
     * Makes the validator weak and removes the headers that describe the uncompressed bytes, for a
     * compressed response or a {@code 304} that may revalidate one.
     */
    private static void describeCompressed(HttpHeaders headers) {
        String etag = headers.get("ETag");
        if (etag != null && !etag.strip().regionMatches(true, 0, "W/", 0, 2)) {
            headers.set("ETag", "W/" + etag.strip());
        }
        // They described the bytes before compression.
        headers.remove("Content-MD5");
        headers.remove("Digest");
        headers.remove("Content-Digest");
        headers.remove("Repr-Digest");
        headers.remove("Accept-Ranges");
    }

    private BodyEncoder encoder(String coding, long length) {
        return switch (coding) {
            case "gzip" -> new ZlibEncoder(compressionLevel, true);
            case "deflate" -> new ZlibEncoder(compressionLevel, false);
            case "br" -> new BrotliEncoder(brotliQuality, windowBits(brotliWindowBits, length));
            case "zstd" -> new ZstdEncoder(windowBits(zstdWindowBits, length));
            default -> throw new IllegalStateException(coding);
        };
    }

    /** The configured window, or a smaller one that still spans a body of known length. */
    static int windowBits(int configured, long length) {
        if (length < 0) return configured;
        int bits = 10;
        while (bits < configured && (1L << bits) - 16 < length) bits++;
        return bits;
    }

    /** The compressor's filters for one exchange. */
    private final class Exchange implements SelectiveFilters {
        /** The coding the client allows, or null. */
        private final String coding;
        /** Whether the request had {@code Accept-Encoding}. */
        private final boolean acceptHeader;
        /** Set when the response, of unknown length, was held for its first body bytes. */
        private boolean held;
        /** Set once the response is being compressed piece by piece. */
        private BodyEncoder encoder;
        private Counters counts;
        private final FlowContext flow;
        /** The settings the response is judged by, once known; null for a {@link PerRoute#DISABLED} exchange. */
        private Settings judgedBy;
        private boolean judged;

        Exchange(String coding, boolean acceptHeader, FlowContext flow) {
            this.coding = coding;
            this.acceptHeader = acceptHeader;
            this.flow = flow;
        }

        /**
         * The settings for this exchange: the compressor's, or its per-route config's over them;
         * null when that config turns compression off. Read with the response, once the
         * exchange's filters are made.
         */
        private Settings settings() {
            if (judged) return judgedBy;
            judged = true;
            PerRoute route = flow == null ? null : flow.filterConfig(PerRoute.class).orElse(null);
            if (route == PerRoute.DISABLED) {
                judgedBy = null;
            } else if (route == null) {
                judgedBy = settings;
            } else {
                Settings types = route.contentTypes == null ? settings : Settings.of(0, route.contentTypes);
                judgedBy = new Settings(route.minContentLength != null ? route.minContentLength : minContentLength,
                        types.exactTypes(), types.typePrefixes());
            }
            return judgedBy;
        }

        /**
         * Holds a response that would be compressed but has no {@code Content-Length} until its
         * first body bytes arrive, as Envoy does: the proxy then hands over the head with the
         * pieces read so far or, when the whole body fit, the response whole, so an empty body is
         * seen to be empty and not given a coding.
         */
        @Override
        public int responseBufferSizeInBytes(HttpResponse response) {
            Settings st = settings();
            held = st != null && coding != null && declaredLength(response) < 0 && ineligible(response, -1, st) == null;
            return held ? 1 : 0;
        }

        @Override
        public boolean streamsResponseWithoutRoom(HttpResponse response) {
            return true;
        }

        @Override
        public boolean sees(Body stream) {
            return stream == Body.RESPONSE && encoder != null;
        }

        @Override
        public HttpObject serverToProxyResponse(HttpObject httpObject) {
            if (httpObject instanceof HttpResponse response) {
                return head(response);
            }
            if (encoder != null && httpObject instanceof HttpContent content) {
                return piece(content);
            }
            return httpObject;
        }

        private HttpObject head(HttpResponse response) {
            if (encoder != null) {
                // A head again (the server was asked again): the earlier body will not follow.
                encoder.end();
                encoder = null;
            }
            Settings st = settings();
            if (st == null) return response;
            boolean full = response instanceof FullHttpMessage;
            long length = full ? StoredResponse.body((FullHttpMessage) response).length : declaredLength(response);
            // Held whole: the origin declared no length, so no minimum applies to what arrived.
            boolean heldWhole = full && held;
            held = false;
            long declared = heldWhole ? -1 : length;
            int code = response.status().code();
            // Envoy's rules: too small whenever Content-Length is below the minimum; no Accept-Encoding
            // counted only for responses with a body that are long enough to compress.
            boolean tooSmall = declared >= 0 && declared < st.minContentLength();
            if (tooSmall) contentLengthTooSmall.increment();
            if (!acceptHeader && !tooSmall && hasBody(code) && length != 0) noAcceptHeader.increment();
            String why = heldWhole && length == 0 ? "empty" : ineligible(response, declared, st);
            if (why != null) {
                if (coding != null) {
                    counters.get(coding).notCompressed.increment();
                    if (code == 304 && unsuitable(response, declaredLength(response), true, st) == null) {
                        // What it revalidates may be a response compressed here, whose ETag was
                        // weakened: a cache merging this 304 must not get the strong one back.
                        describeCompressed(response.headers());
                    }
                }
                // Envoy adds Vary before it holds the head, so an empty body keeps it.
                if (heldWhole && length == 0) addVary(response.headers());
                return response;
            }
            if (coding == null) {
                // The same resource is compressed for clients that allow it.
                addVary(response.headers());
                return response;
            }
            counts = counters.get(coding);
            BodyEncoder created = encoder(coding, length);
            if (full) {
                FullHttpMessage message = (FullHttpMessage) response;
                byte[] plain = StoredResponse.body(message);
                byte[] packed;
                try {
                    packed = created.encode(plain, true);
                } catch (RuntimeException | BrotliException e) {
                    LOG.log(Level.WARNING, "cannot compress a response with " + coding + "; sending it as it is", e);
                    counts.notCompressed.increment();
                    return response;
                } finally {
                    created.end();
                }
                rewriteHead(response, coding);
                message.setContent(packed);
                response.headers().set(HttpHeaderNames.CONTENT_LENGTH, packed.length);
                counts.compressed.increment();
                counts.uncompressedBytes.add(plain.length);
                counts.compressedBytes.add(packed.length);
                return response;
            }
            rewriteHead(response, coding);
            encoder = created;
            counts.compressed.increment();
            return response;
        }

        private HttpObject piece(HttpContent content) {
            boolean last = content instanceof LastHttpContent;
            byte[] plain = content.content();
            byte[] packed;
            try {
                packed = encoder.encode(plain, last);
            } catch (RuntimeException | BrotliException e) {
                // The head is gone with Content-Encoding: the body cannot be finished correctly.
                LOG.log(Level.WARNING, "compressing a response with " + coding + " failed; aborting it", e);
                return null;
            }
            counts.uncompressedBytes.add(plain.length);
            counts.compressedBytes.add(packed.length);
            if (last) {
                encoder.end();
                encoder = null;
            }
            content.setContent(packed);
            return content;
        }

        @Override
        public void exchangeEnded(boolean completed) {
            BodyEncoder e = encoder;
            encoder = null;
            if (e != null) e.end();
        }
    }

    /** Per-coding counters. */
    private static final class Counters {
        final LongAdder compressed = new LongAdder();
        final LongAdder notCompressed = new LongAdder();
        final LongAdder uncompressedBytes = new LongAdder();
        final LongAdder compressedBytes = new LongAdder();
    }

    /** Compresses one body piece by piece; every piece's output is decodable up to its end. */
    private interface BodyEncoder {
        /** The compressed bytes for {@code plain}, ending the stream when {@code last}. */
        byte[] encode(byte[] plain, boolean last) throws BrotliException;

        /** Releases the encoder's resources; safe to call more than once. */
        void end();
    }

    /** {@code gzip} (RFC 1952) or zlib-wrapped {@code deflate} (RFC 1950) with sync flushes. */
    private static final class ZlibEncoder implements BodyEncoder {
        /** Magic, CM=8, no flags, no mtime, no extra flags, OS unknown. */
        private static final byte[] GZIP_HEADER = {0x1f, (byte) 0x8b, 8, 0, 0, 0, 0, 0, 0, (byte) 0xff};

        private final Deflater deflater;
        private final boolean gzip;
        private final CRC32 crc = new CRC32();
        private final byte[] buffer = new byte[8192];
        private boolean started;
        private boolean ended;

        ZlibEncoder(int level, boolean gzip) {
            this.deflater = new Deflater(level, gzip);
            this.gzip = gzip;
        }

        @Override
        public byte[] encode(byte[] plain, boolean last) {
            if (plain.length == 0 && !last) return plain;
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(64, plain.length / 2 + 32));
            if (gzip && !started) out.writeBytes(GZIP_HEADER);
            started = true;
            if (gzip) crc.update(plain);
            deflater.setInput(plain);
            if (last) {
                deflater.finish();
                while (!deflater.finished()) {
                    int n = deflater.deflate(buffer);
                    out.write(buffer, 0, n);
                }
                if (gzip) {
                    writeIntLe(out, (int) crc.getValue());
                    writeIntLe(out, (int) deflater.getBytesRead());
                }
            } else {
                int n;
                do {
                    n = deflater.deflate(buffer, 0, buffer.length, Deflater.SYNC_FLUSH);
                    out.write(buffer, 0, n);
                } while (n == buffer.length);
            }
            return out.toByteArray();
        }

        private static void writeIntLe(ByteArrayOutputStream out, int v) {
            out.write(v);
            out.write(v >>> 8);
            out.write(v >>> 16);
            out.write(v >>> 24);
        }

        @Override
        public void end() {
            if (!ended) {
                ended = true;
                deflater.end();
            }
        }
    }

    /** {@code br} with jaybrotli, flushed after each piece. */
    private static final class BrotliEncoder implements BodyEncoder {
        private final Encoder encoder;
        private byte[] out = new byte[256];
        private int size;

        BrotliEncoder(int quality, int windowBits) {
            encoder = new Encoder(EncoderOptions.defaults().withQuality(quality).withWindowBits(windowBits))
                    .onCompressed(this::append);
        }

        private void append(ByteBuffer b) {
            int n = b.remaining();
            if (n > out.length - size) out = Arrays.copyOf(out, Math.max(2 * out.length, size + n));
            b.get(out, size, n);
            size += n;
        }

        @Override
        public byte[] encode(byte[] plain, boolean last) throws BrotliException {
            if (plain.length == 0 && !last) return plain;
            size = 0;
            if (plain.length > 0) encoder.receive(ByteBuffer.wrap(plain));
            if (last) {
                encoder.close();
            } else {
                encoder.flush();
            }
            return Arrays.copyOf(out, size);
        }

        @Override
        public void end() {
            // Heap only: nothing to release.
        }
    }

    /** {@code zstd} with the {@code zstd-encoder} module, a block or more for each piece. Only created when it is there. */
    private static final class ZstdEncoder implements BodyEncoder {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private final ZstdOutputStream encoder;

        ZstdEncoder(int windowBits) {
            encoder = ZstdCompressor.withWindowBits(windowBits).outputStream(out);
        }

        static boolean present() {
            try {
                Class.forName("io.github.mahmoudimus.zstd.encoder.ZstdOutputStream", false,
                        ResponseCompressor.class.getClassLoader());
                return true;
            } catch (ClassNotFoundException | LinkageError e) {
                return false;
            }
        }

        @Override
        public byte[] encode(byte[] plain, boolean last) {
            if (plain.length == 0 && !last) return plain;
            out.reset();
            try {
                encoder.write(plain);
                if (last) encoder.finish();
                else encoder.flush();
            } catch (IOException e) {
                throw new UncheckedIOException(e); // not into memory
            }
            return out.toByteArray();
        }

        @Override
        public void end() {
            // Heap only: nothing to release.
        }
    }

    /**
     * A per-route compressor config for an exchange ({@link FlowContext#setFilterConfig}), as
     * Envoy's {@code CompressorPerRoute}: a minimum length and media types that replace the
     * compressor's for the exchange (a setting left out stays the compressor's), or {@link
     * #DISABLED}. The codings and the encoders' settings stay the compressor's.
     */
    public static final class PerRoute {
        /** Leaves the exchange's response as it is. */
        public static final PerRoute DISABLED = new PerRoute(null, null);

        final Integer minContentLength;
        final List<String> contentTypes;

        private PerRoute(Integer minContentLength, List<String> contentTypes) {
            this.minContentLength = minContentLength;
            this.contentTypes = contentTypes;
        }

        /**
         * A per-route config of the settings given, as {@link Builder#minContentLength} and
         * {@link Builder#contentTypes} take them.
         *
         * @param minContentLength the smallest {@code Content-Length} compressed, or null for the compressor's
         * @param contentTypes the media types compressed, or null for the compressor's
         * @return the config
         * @throws IllegalArgumentException as the builder's methods do
         */
        public static PerRoute of(Integer minContentLength, Collection<String> contentTypes) {
            Builder b = builder();
            if (minContentLength != null) b.minContentLength(minContentLength);
            if (contentTypes != null) b.contentTypes(contentTypes);
            return new PerRoute(minContentLength, contentTypes == null ? null : List.copyOf(b.contentTypes));
        }

        /** {@return whether this is {@link #DISABLED}} */
        public boolean disabled() {
            return this == DISABLED;
        }

        /** {@return the minimum length it sets, or empty for the compressor's} */
        public java.util.OptionalInt minContentLength() {
            return minContentLength == null ? java.util.OptionalInt.empty() : java.util.OptionalInt.of(minContentLength);
        }

        /** {@return the media types it sets, or empty for the compressor's} */
        public java.util.Optional<List<String>> contentTypes() {
            return java.util.Optional.ofNullable(contentTypes);
        }

        @Override
        public String toString() {
            if (this == DISABLED) return "disabled";
            return "min_content_length=" + (minContentLength == null ? "default" : minContentLength)
                    + ",content_types=" + (contentTypes == null ? "default" : String.join(";", contentTypes));
        }
    }

    /** Configures a {@link ResponseCompressor}. */
    public static final class Builder {
        private List<String> codings = CODINGS;
        private int minContentLength = DEFAULT_MIN_CONTENT_LENGTH;
        private Collection<String> contentTypes = DEFAULT_CONTENT_TYPES;
        private int compressionLevel = Deflater.DEFAULT_COMPRESSION;
        private int brotliQuality = DEFAULT_BROTLI_QUALITY;
        private int brotliWindowBits = DEFAULT_BROTLI_WINDOW_BITS;
        private int zstdWindowBits = DEFAULT_ZSTD_WINDOW_BITS;

        private Builder() {}

        /**
         * The codings to produce, in order of preference for equal quality values: some of {@code
         * br}, {@code gzip}, {@code deflate} and {@code zstd}, which needs the {@code zstd-encoder}
         * module (default {@link #CODINGS}).
         *
         * @param codings the codings, at least one, each once
         * @return this builder
         * @throws IllegalArgumentException for an unknown, repeated or missing coding
         */
        public Builder codings(String... codings) {
            if (codings.length == 0) throw new IllegalArgumentException("no codings");
            Set<String> seen = new LinkedHashSet<>();
            for (String coding : codings) {
                String c = Objects.requireNonNull(coding, "coding").strip().toLowerCase(Locale.ROOT);
                if (!CODINGS.contains(c)) {
                    throw new IllegalArgumentException("unsupported coding: " + coding
                            + (c.equals("zstd") ? " (it needs the zstd-encoder module on the class path)" : ""));
                }
                if (!seen.add(c)) throw new IllegalArgumentException("coding listed twice: " + coding);
            }
            this.codings = List.copyOf(seen);
            return this;
        }

        /**
         * The smallest {@code Content-Length} compressed (default 30, as Envoy's {@code
         * min_content_length}). Bodies without a {@code Content-Length} are compressed whatever
         * their size, unless empty.
         *
         * @param bytes the minimum, 0 or more
         * @return this builder
         */
        public Builder minContentLength(int bytes) {
            if (bytes < 0) throw new IllegalArgumentException("negative minimum content length: " + bytes);
            this.minContentLength = bytes;
            return this;
        }

        /**
         * The media types compressed, such as {@code text/html}, or {@code text/*} for a whole
         * top-level type; default {@link #DEFAULT_CONTENT_TYPES}. Compared without parameters and
         * case.
         *
         * @param types the media types, at least one
         * @return this builder
         */
        public Builder contentTypes(Collection<String> types) {
            if (types.isEmpty()) throw new IllegalArgumentException("no content types");
            List<String> normalized = new java.util.ArrayList<>();
            for (String type : types) {
                String t = Objects.requireNonNull(type, "type").strip().toLowerCase(Locale.ROOT);
                int slash = t.indexOf('/');
                if (slash <= 0 || slash == t.length() - 1 || t.indexOf(';') >= 0) {
                    throw new IllegalArgumentException("not a media type: " + type);
                }
                normalized.add(t);
            }
            this.contentTypes = List.copyOf(normalized);
            return this;
        }

        /**
         * The zlib level for {@code gzip} and {@code deflate}: 1 (fastest) to 9 (smallest), or -1
         * for zlib's default (6), which is the default here as in Envoy.
         *
         * @param level the level
         * @return this builder
         */
        public Builder compressionLevel(int level) {
            if (level != Deflater.DEFAULT_COMPRESSION && (level < 1 || level > 9)) {
                throw new IllegalArgumentException("compression level must be 1 to 9, or -1: " + level);
            }
            this.compressionLevel = level;
            return this;
        }

        /**
         * The Brotli quality, 0 (fastest) to 11 (smallest); default 3, as Envoy.
         *
         * @param quality the quality
         * @return this builder
         */
        public Builder brotliQuality(int quality) {
            if (quality < 0 || quality > 11) throw new IllegalArgumentException("brotli quality must be 0 to 11: " + quality);
            this.brotliQuality = quality;
            return this;
        }

        /**
         * The Brotli window, 10 to 24 bits; default 18, as Envoy. A body whose {@code
         * Content-Length} a smaller window spans gets the smaller one, which costs the client's
         * decoder less memory.
         *
         * @param bits the window size in bits
         * @return this builder
         */
        public Builder brotliWindowBits(int bits) {
            if (bits < 10 || bits > 24) throw new IllegalArgumentException("brotli window bits must be 10 to 24: " + bits);
            this.brotliWindowBits = bits;
            return this;
        }

        /**
         * The zstd window, 10 to 23 bits (8 MiB, the most a client has to take: RFC 9659); default 18. A
         * body whose {@code Content-Length} a smaller window spans gets the smaller one. A larger window
         * finds more to repeat in long bodies, and each response being compressed may take twice the window,
         * up to 1 MiB of tables, and the buffers of a block: about 1 MiB more at the default window
         * (literals 128 KiB, the three arrays of sequences about 384 KiB, their codes 96 KiB, and about
         * 385 KiB to write the block in), less for a window under a block's 128 KiB: about 2.1 MiB of
         * the encoder's working memory at 18 bits. Up to a block (128 KiB) of output waits to be
         * written besides: about 2.2 MiB. A buffered response ({@link
         * org.microproxy.http.FullHttpResponse}) also holds its whole compressed output, in a {@link
         * java.io.ByteArrayOutputStream} and in the copy {@code toByteArray()} makes of it, so an
         * incompressible 8 MiB body can need about 16 MiB more. That buffer keeps its largest size
         * from one piece to the next.
         *
         * @param bits the window size in bits
         * @return this builder
         */
        public Builder zstdWindowBits(int bits) {
            if (bits < 10 || bits > 23) throw new IllegalArgumentException("zstd window bits must be 10 to 23: " + bits);
            this.zstdWindowBits = bits;
            return this;
        }

        /**
         * Creates the configured compressor.
         *
         * @return the compressor
         */
        public ResponseCompressor build() {
            return new ResponseCompressor(this);
        }
    }
}

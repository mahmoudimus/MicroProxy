package io.github.mahmoudimus.http2;

/**
 * A decoded field section is larger than the decoder's SETTINGS_MAX_HEADER_LIST_SIZE. This is a
 * stream error: the whole field block was still decoded, so the HPACK state is intact and the
 * connection can continue. A server would typically answer the request with 431 (Request Header
 * Fields Too Large) or reset the stream with {@link #errorCode()}.
 */
public final class HeaderListSizeException extends Http2Exception {

    private static final long serialVersionUID = 1L;

    /**
     * The decoded field section size in octets.
     */
    private final long size;
    /**
     * The configured decoded field section limit in octets.
     */
    private final long limit;

    /**
     * The value of the section's {@code :protocol} field, or null.
     */
    private final String protocol;

    HeaderListSizeException(int streamId, long size, long limit, String protocol) {
        super(ErrorCode.PROTOCOL_ERROR, streamId, false,
                "header list of at least " + size + " octets exceeds SETTINGS_MAX_HEADER_LIST_SIZE " + limit);
        this.size = size;
        this.limit = limit;
        this.protocol = protocol;
    }

    /**
     * The size of the field section, counted as SETTINGS_MAX_HEADER_LIST_SIZE counts it.
     *
     * @return the decoded field section size in octets
     */
    public long size() {
        return size;
    }

    /**
     * The configured decoded field section limit in octets.
     *
     * @return the configured limit in octets
     */
    public long limit() {
        return limit;
    }

    /**
     * The section's {@code :protocol} (RFC 8441), wherever in it the field was, so a server can tell
     * what kind of request it answers; the section's other fields are not kept.
     *
     * @return the value of the first {@code :protocol} field, or null if there was none
     */
    public String protocol() {
        return protocol;
    }
}

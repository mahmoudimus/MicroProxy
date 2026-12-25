package org.microproxy.impl;

import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.FullHttpMessage;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/**
 * A response whose body is somebody else's array, a cache entry's: any number of exchanges send the one
 * array. Whoever asks for the {@link #content} may write into it, and gets a copy, which is counted among
 * the bodies held ({@link HeldBytes}).
 *
 * <p>Internal to the proxy; public for its {@code cache} and {@code extras} packages.
 */
public class StoredResponse extends DefaultFullHttpResponse {

    /** The shared array; null once the response has a body of its own. */
    private byte[] stored;

    /**
     * Creates a complete response.
     *
     * @param status response status
     * @param stored the body, which is not written into
     */
    protected StoredResponse(HttpResponseStatus status, byte[] stored) {
        super(HttpVersion.HTTP_1_1, status);
        this.stored = stored;
    }

    /**
     * {@return the body of {@code message}, to be read only}
     *
     * @param message any complete message
     */
    public static byte[] body(FullHttpMessage message) {
        return message instanceof StoredResponse r && r.stored != null ? r.stored : message.content();
    }

    @Override
    public byte[] content() {
        if (stored != null) {
            HeldBytes.take(stored.length);
            setContent(stored.clone());
        }
        return super.content();
    }

    @Override
    public FullHttpResponse setContent(byte[] content) {
        super.setContent(content);
        stored = null;
        return this;
    }
}

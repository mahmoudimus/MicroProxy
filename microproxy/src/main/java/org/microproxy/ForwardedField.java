package org.microproxy;

import java.util.Objects;

/**
 * A request field in which a reverse proxy tells its server who the client is ({@link
 * FlowContext#getForwardedFields}).
 *
 * @param value the field's one value, as the proxy set it
 * @param scheme the client's scheme, if the value says it, after those that hops in front told; else empty
 * @param others what else it says, such as the host the client asked for, without the addresses; else empty
 */
public record ForwardedField(String value, String scheme, String others) {
    /** Checks the parts. */
    public ForwardedField {
        Objects.requireNonNull(value, "value");
        Objects.requireNonNull(scheme, "scheme");
        Objects.requireNonNull(others, "others");
    }
}

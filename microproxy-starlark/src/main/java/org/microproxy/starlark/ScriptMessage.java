package org.microproxy.starlark;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import org.microproxy.http.FullHttpMessage;
import org.microproxy.http.HttpBodies;
import org.microproxy.http.HttpMessage;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkBytes;
import org.microproxy.thirdparty.starlark.eval.Structure;

/**
 * Body and header access shared by {@link ScriptRequest} and {@link ScriptResponse}. {@code body}
 * and {@code text} are the content-decoded body (bytes and text in the declared charset). Reading them
 * fails when the body was streamed rather than buffered, is too large, or is not what its headers say:
 * a script that is to find something in it must not take that for a body without it. {@code has_body}
 * and {@code has_text} tell beforehand. Assigning either re-encodes with the message's content coding.
 */
abstract class ScriptMessage implements Structure {

    final HttpMessage message;
    final boolean readOnly;
    private final ScriptHeaders headers;
    private byte[] decoded;

    ScriptMessage(HttpMessage message, boolean readOnly) {
        this.message = message;
        this.readOnly = readOnly;
        this.headers = new ScriptHeaders(message.headers(), readOnly);
    }

    ScriptHeaders headers() {
        return headers;
    }

    /** Whether the whole body is available. */
    boolean buffered() {
        return message instanceof FullHttpMessage;
    }

    /** Whether the message has no body, and so nothing that was not read. */
    abstract boolean bodiless();

    /**
     * Whether the script holds the body. (Reading one that is not in its coding fails all the same: a
     * script that asks this before it looks for something is not to pass that over.)
     */
    boolean hasBody() {
        return buffered() || bodiless();
    }

    /** Whether the script holds the body, and it can be read as text. */
    boolean hasText() {
        try {
            text();
            return true;
        } catch (EvalException e) {
            return false;
        }
    }

    Object body() throws EvalException {
        return StarlarkBytes.of(null, decoded());
    }

    Object text() throws EvalException {
        Charset charset = HttpBodies.charset(message, StandardCharsets.UTF_8);
        try {
            return charset.newDecoder().decode(ByteBuffer.wrap(decoded())).toString();
        } catch (CharacterCodingException e) {
            throw Starlark.errorf("text is not available: the body is not valid %s (has_text tells beforehand)", charset.name());
        }
    }

    void setBody(Object value) throws EvalException {
        byte[] bytes;
        if (value instanceof StarlarkBytes b) {
            bytes = b.toByteArray();
        } else if (value instanceof String s) {
            bytes = s.getBytes(HttpBodies.charset(message, StandardCharsets.UTF_8));
        } else {
            throw Starlark.errorf("body must be bytes or string, not %s", Starlark.type(value));
        }
        checkWritable("body");
        // Nothing for nothing: a 204 or the answer to a HEAD stays as it is, its Content-Length included.
        if (bytes.length == 0 && empty()) return;
        FullHttpMessage full = writableBody("body");
        try {
            HttpBodies.setDecoded(full, bytes);
        } catch (IOException e) {
            throw Starlark.errorf("cannot encode body: %s", e.getMessage());
        }
        decoded = bytes;
    }

    void setText(Object value) throws EvalException {
        if (!(value instanceof String)) {
            throw Starlark.errorf("text must be a string, not %s", Starlark.type(value));
        }
        setBody(value);
    }

    /** Whether the script holds the body and there is nothing in it. */
    private boolean empty() {
        return message instanceof FullHttpMessage full ? full.content().length == 0 : bodiless();
    }

    private byte[] decoded() throws EvalException {
        if (decoded == null) {
            // (Nothing is in any coding, also when a Content-Encoding says so.)
            if (empty()) return new byte[0];
            if (!buffered()) {
                throw Starlark.errorf("the body is not available: it was not asked for, or is larger than a script may hold"
                        + " (has_body tells beforehand)");
            }
            try {
                decoded = HttpBodies.decoded((FullHttpMessage) message);
            } catch (IOException e) {
                throw Starlark.errorf("cannot decode body: %s", e.getMessage());
            }
        }
        return decoded;
    }

    private FullHttpMessage writableBody(String field) throws EvalException {
        checkWritable(field);
        if (!(message instanceof FullHttpMessage full)) {
            throw Starlark.errorf("%s is not available: the body was streamed, not buffered", field);
        }
        return full;
    }

    void checkWritable(String field) throws EvalException {
        if (readOnly) {
            throw Starlark.errorf("%s is read-only here", field);
        }
    }

    @Override
    public String getErrorMessageForUnknownField(String field) {
        return Starlark.type(this) + " has no field '" + field + "'";
    }
}

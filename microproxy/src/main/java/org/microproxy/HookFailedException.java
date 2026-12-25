package org.microproxy;

import java.util.Objects;

/**
 * A hook gave no verdict: it failed, ran out of its time or budget, or returned what it may not.
 * Any exception a hook throws means the same to the proxy, which does not pass on what the hook was
 * to judge ({@link HttpProxyServerBootstrap#withHookFailureModeAllow}). This one names the code
 * that failed, and carries no stack trace: its message says what happened, as a script's does.
 */
public class HookFailedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String source;

    /**
     * Creates the exception.
     *
     * @param source the name of the code that failed, a script's file name say: failures are logged at
     *     most once per interval for each
     * @param message what happened
     */
    public HookFailedException(String source, String message) {
        super(message, null, false, false);
        this.source = Objects.requireNonNull(source);
    }

    /** {@return the name of the code that failed} */
    public String source() {
        return source;
    }
}
